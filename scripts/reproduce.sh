#!/usr/bin/env bash
# 修正前の構成で、4つの観点の欠陥（設定と境界の欠如）が実際にあることを確かめる。
# 127.0.0.1 の演習環境専用。架空の利用者・架空のデータだけを使う。
# 交換コードは、このスクリプト自身が始めたログインのものだけを扱い、他人のコードを得る処理は含めない。
# 4つすべてが再現できたときだけ終了コード0。どれかが再現できなければ（修正済みなら）終了コード1。
# 判定できなかったとき（コマンドが無い・ポートがほかのサービスとぶつかっている・サービスが起動しない・
# 起動後の通信の失敗・想定外の応答や例外など）は遮断とは数えず、ERROR を表示して終了コード2。
set -euo pipefail

cd "$(dirname "$0")/.."
BLOG_URL="http://127.0.0.1:${LAB_PORT:-26560}"
IDP_URL="http://127.0.0.1:${LAB_IDP_PORT:-26561}"
SITE_URL="http://127.0.0.1:${LAB_SITE_PORT:-26562}"
export BLOG_URL IDP_URL SITE_URL

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 2
  fi
done

echo "=== [0] Waiting for the lab services (${BLOG_URL}, ${IDP_URL}, ${SITE_URL}) ==="
ready_state() {
  local url="$1" want="$2" resp
  resp="$(curl -fsS -m 2 "${url}/ready" 2>/dev/null || true)"
  if [[ -z "$resp" ]]; then
    echo "waiting"
    return
  fi
  printf '%s' "$resp" | python3 -c 'import sys, json
want = sys.argv[1]
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
print("ready" if isinstance(d, dict) and d.get("service") == want else "other")' "$want" 2>/dev/null || echo other
}
ready_ok=0
for _ in $(seq 1 60); do
  s1="$(ready_state "$BLOG_URL" jusnity-redirect-lab-blog)"
  s2="$(ready_state "$IDP_URL" jusnity-redirect-lab-idp)"
  s3="$(ready_state "$SITE_URL" jusnity-redirect-lab-site)"
  if [[ "$s1" == "other" || "$s2" == "other" || "$s3" == "other" ]]; then
    echo "ERROR: a port answered, but it is not this lab's service (another service on the port?). Set LAB_PORT / LAB_IDP_PORT / LAB_SITE_PORT or stop the other service." >&2
    exit 2
  fi
  if [[ "$s1" == "ready" && "$s2" == "ready" && "$s3" == "ready" ]]; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab services are not ready. Run 'docker compose up -d --build' first." >&2
  exit 2
fi
echo "  ready"

python3 - <<'PY'
import json, os, re, sys, traceback, urllib.error, urllib.parse, urllib.request
from http.client import HTTPException

BLOG, IDP, SITE = os.environ["BLOG_URL"], os.environ["IDP_URL"], os.environ["SITE_URL"]
REDIRECTS = (301, 302, 303, 307, 308)


def _unexpected(exc_type, exc, tb):
    """想定外の例外（応答の途中切れ・JSON でない応答など）は、遮断とも失敗とも数えず判定不能（終了コード2）にする。"""
    traceback.print_exception(exc_type, exc, tb)
    print(f"RESULT: ERROR - unexpected {exc_type.__name__} (not counted as blocked): {exc}")
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(2)


sys.excepthook = _unexpected


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def http(method, url, headers=None, body=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with _OPENER.open(req, timeout=8) as r:
            return r.status, r.headers, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, HTTPException) as e:
        return None, None, f"connection error: {e}"


def foreign_refs(html, own):
    """HTML（コメントを除く）の中の、own 以外のオリジンへの参照。引用符の種類・引用符なし・//host の形・srcset も拾う。"""
    html = re.sub(r"(?s)<!--.*?-->", " ", html or "")
    own_keys = {(urllib.parse.urlsplit(o).scheme, urllib.parse.urlsplit(o).hostname, urllib.parse.urlsplit(o).port) for o in own}
    found = set()
    for m in re.finditer(r"(?i)(?:https?:)?//([A-Za-z0-9.\-]+(?::\d+)?)", html):
        text = m.group(0)
        if text.startswith("//"):
            prev = html[max(0, m.start() - 20):m.start()]
            if not re.search(r"""(?i)(?:src|href|action|data|poster|ping|srcset)\s*=\s*["']?\s*$|url\(\s*["']?\s*$|,\s*$""", prev):
                continue
        u = urllib.parse.urlsplit(text if text.lower().startswith("http") else "http:" + text)
        try:
            port = u.port
        except ValueError:
            port = None
        if (u.scheme or "http", u.hostname, port) not in own_keys:
            found.add(f"{u.scheme or 'http'}://{u.netloc}")
    return sorted(found)


class Browser:
    """ブログ API の Cookie だけを持つ、最小のブラウザ役。"""

    def __init__(self):
        self.jar = {}

    def absorb(self, headers):
        if headers is None:
            return
        for sc in headers.get_all("Set-Cookie") or []:
            first, _, attrs = sc.partition(";")
            name, _, value = first.partition("=")
            name, value, low = name.strip(), value.strip(), attrs.lower()
            if not name:
                continue
            if re.search(r"max-age=(0|-\d+)", low) or "expires=thu, 01 jan 1970" in low:
                self.jar.pop(name, None)
            else:
                self.jar[name] = value

    def blog(self, method, path_or_url, headers=None, body=None):
        url = path_or_url if path_or_url.startswith("http") else BLOG + path_or_url
        h = dict(headers or {})
        if self.jar:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar.items())
        st, hd, b = http(method, url, h, body)
        self.absorb(hd)
        return st, hd, b


def qparam(url, key):
    v = urllib.parse.parse_qs(urllib.parse.urlsplit(url or "").query).get(key)
    return v[0] if v else None


def location(headers):
    return headers.get("Location") if headers is not None else None


def run_login(redirect, hint="alice"):
    """ログインの入口 → 模擬プロバイダー（自動同意）→ コールバック、までを1つのブラウザ役で進める。"""
    b = Browser()
    out = {"browser": b}
    qs = urllib.parse.urlencode({"redirect_uri": redirect, "login_hint": hint})
    st, hd, body = b.blog("GET", f"/oauth/demo/login?{qs}")
    loc = location(hd)
    out["entry_status"] = st
    out["issued"] = bool(st in REDIRECTS and loc and loc.startswith(IDP + "/") and qparam(loc, "state"))
    if not out["issued"]:
        return out
    st2, hd2, _ = http("GET", loc)
    cb = location(hd2)
    if st2 not in REDIRECTS or not cb or not cb.startswith(BLOG + "/oauth/demo/callback"):
        out["error"] = f"provider step failed (HTTP {st2})"
        return out
    st3, hd3, body3 = b.blog("GET", cb)
    out["callback_status"], out["location"], out["callback_body"] = st3, location(hd3), body3
    return out


reproduced = []
not_reproduced = []
errors = []


def err(msg):
    """通信の失敗など、再現したかどうかを判定できなかった場合（遮断とは数えない）。"""
    print(f"ERROR: {msg}")
    errors.append(msg)


def rep(layer, msg):
    print(f"REPRODUCED {layer}: {msg}")
    reproduced.append(layer)


def nrep(layer, msg):
    print(f"NOT REPRODUCED {layer}: {msg}")
    not_reproduced.append(layer)


notice = SITE + "/notice"

print("=== [1] Layer 2: login / bind entry accepts a non-allowlisted path and issues a signed state ===")
attack = run_login(notice)
if attack["entry_status"] is None:
    err(f"login entry with redirect_uri={notice}: no HTTP response (connection error)")
elif attack["issued"]:
    rep("Layer 2 (login entry)", f"redirect_uri={notice} was accepted; HTTP {attack['entry_status']} to the provider with a signed state")
else:
    nrep("Layer 2 (login entry)", f"redirect_uri={notice} was rejected at the entry (HTTP {attack['entry_status']}); no state was issued")

st, _, body = http("POST", BLOG + "/api/auth/login", body={"username": "carol", "password": "lab-demo-pass-carol"})
tok = json.loads(body).get("accessToken") if st == 200 else None
if not tok:
    print(f"ERROR: demo password login for carol failed (HTTP {st})", file=sys.stderr)
    sys.exit(2)
st, _, body = http("POST", BLOG + "/api/oauth/demo/bind", {"Authorization": f"Bearer {tok}"}, {"redirect_uri": notice})
bind_url = None
if st == 200:
    try:
        bind_url = json.loads(body).get("authorize_url")
    except ValueError:
        bind_url = None
if st is None:
    err(f"bind entry with redirect_uri={notice}: no HTTP response (connection error)")
elif bind_url and qparam(bind_url, "state"):
    rep("Layer 2 (bind entry)", f"bind with redirect_uri={notice} returned HTTP 200 and a signed state")
else:
    nrep("Layer 2 (bind entry)", f"bind with redirect_uri={notice} was rejected (HTTP {st}); no state was issued")

print("=== [2] Layer 1: callback compares only scheme and host, and lands the exchange code on any path ===")
loc = attack.get("location") or ""
if attack["entry_status"] is None:
    err("the login entry gave no HTTP response, so the callback could not be checked")
elif attack["issued"] and (attack.get("error") or attack.get("callback_status") is None):
    err(f"callback step for {notice}: {attack.get('error') or 'no HTTP response (connection error)'}")
elif not attack["issued"]:
    nrep("Layer 1 (callback)", "the entry rejected the path, so the callback could not be reached with it")
elif attack.get("callback_status") in REDIRECTS and loc.startswith(notice) and qparam(loc, "code"):
    rep("Layer 1 (callback)", f"callback answered HTTP {attack['callback_status']} to {notice}?code=<one-time exchange code> (path was not compared)")
    st, _, page = http("GET", notice)
    ext = foreign_refs(page, {SITE, BLOG})
    print(f"  note: {notice} loads resources from {ext} (fictional .invalid hosts; a browser would send the full URL as Referer)")
else:
    nrep("Layer 1 (callback)", f"callback did not land the code on {notice} (HTTP {attack.get('callback_status')}, Location={loc[:80]!r})")

print("=== [3] Layer 3: landing page lacks Referrer-Policy: no-referrer or loads third-party resources ===")
st, hd, page = http("GET", SITE + "/auth?code=demo-not-a-real-code")
header = (hd.get("Referrer-Policy") if hd is not None else None) or ""


def effective_policy(header_value, html):
    """ヘッダーの最後の値を起点に、head の meta referrer が順に上書きした後の値（ブラウザの扱いと同じ順）。"""
    toks = [t.strip().lower() for t in header_value.split(",") if t.strip()]
    pol = toks[-1] if toks else ""
    for tag in re.findall(r"(?is)<meta\b[^>]*>", (html or "").split("</head>", 1)[0]):
        if re.search(r"""name\s*=\s*["']?referrer["']?""", tag, re.I):
            m = re.search(r"""content\s*=\s*["']?\s*([a-z\-]+)""", tag, re.I)
            if m:
                pol = m.group(1).lower()
    return pol


policy = effective_policy(header, page)
ext = foreign_refs(page, {SITE, BLOG})
if st is None:
    err("/auth: no HTTP response (connection error)")
elif st == 200 and (policy != "no-referrer" or ext):
    rep("Layer 3 (landing page)", f"/auth has Referrer-Policy={policy or '(none)'} and loads {ext or 'nothing from other origins'} (either one is enough to leak the URL)")
else:
    nrep("Layer 3 (landing page)", f"/auth returned HTTP {st}, Referrer-Policy={policy or '(none)'}, third-party origins={ext}")

print("=== [4] Layer 4: exchange is not bound to the session that started the login ===")
own = run_login(SITE + "/auth")
code = qparam(own.get("location"), "code") if own.get("callback_status") in REDIRECTS else None
if own.get("entry_status") is None or own.get("error") or (own.get("issued") and own.get("callback_status") is None):
    err(f"normal login for the exchange check: {own.get('error') or 'no HTTP response (connection error)'}")
elif not code:
    nrep("Layer 4 (exchange)", f"normal login did not return an exchange code (entry HTTP {own.get('entry_status')}, callback HTTP {own.get('callback_status')})")
else:
    # このスクリプト自身が始めたログインのコードを、開始時の Cookie を持たない別のクライアントから交換する
    st, _, body = http("POST", BLOG + "/api/auth/exchange", body={"code": code})
    got = None
    if st == 200:
        try:
            got = json.loads(body).get("accessToken")
        except ValueError:
            got = None
    if st is None:
        err("exchange: no HTTP response (connection error)")
    elif got:
        rep("Layer 4 (exchange)", f"a client without the starting session's cookies {sorted(own['browser'].jar) or '(none were set)'} exchanged the code (HTTP 200, tokens returned)")
    else:
        nrep("Layer 4 (exchange)", f"exchange without the starting session was refused (HTTP {st})")

print("")
if errors:
    print(f"RESULT: ERROR - {len(errors)} check(s) could not be judged (not counted as blocked): {errors}")
    sys.exit(2)
if not_reproduced:
    print(f"RESULT: {len(not_reproduced)} of {len(reproduced) + len(not_reproduced)} checks were not reproduced (the defect is blocked): {not_reproduced}")
    sys.exit(1)
print("ALL VULNERABILITY REPRODUCTION CHECKS PASSED")
PY
