#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：許可された到着ページへのログイン（交換コードの発行・交換・利用者の確認）と、
#      ログイン済みの利用者のアカウント連携が壊れていないこと
#   ② 代表攻撃：scripts/reproduce.sh で再現した「許可されたホストの許可されていないパスへ
#      交換コードを付けて戻させる」操作が成立しないこと（入口とコールバックのどちらで止めてもよい）
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
BLOG_URL="http://127.0.0.1:${LAB_PORT:-26560}"
IDP_URL="http://127.0.0.1:${LAB_IDP_PORT:-26561}"
SITE_URL="http://127.0.0.1:${LAB_SITE_PORT:-26562}"
RUN_ID="$(date +%s)-${RANDOM}"
export BLOG_URL IDP_URL SITE_URL RUN_ID

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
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
    exit 1
  fi
  if [[ "$s1" == "ready" && "$s2" == "ready" && "$s3" == "ready" ]]; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab services are not ready. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if python3 - <<'PY'
import json, os, re, sys, urllib.error, urllib.parse, urllib.request

BLOG, IDP, SITE = os.environ["BLOG_URL"], os.environ["IDP_URL"], os.environ["SITE_URL"]
RUN_ID = os.environ["RUN_ID"]
REDIRECTS = (301, 302, 303, 307, 308)
problems = []
errors = []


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
    except (urllib.error.URLError, OSError) as e:
        return None, None, f"connection error: {e}"


def as_json(body):
    try:
        v = json.loads(body)
    except (TypeError, ValueError):
        return {}
    return v if isinstance(v, dict) else {}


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


def follow_provider(b, authorize_url):
    """模擬プロバイダー（自動同意）を通して、同じブラウザ役でコールバックを開く。"""
    st, hd, _ = http("GET", authorize_url)
    cb = location(hd)
    if st not in REDIRECTS or not cb or not cb.startswith(BLOG + "/oauth/demo/callback"):
        return {"error": f"provider step failed (HTTP {st})"}
    st2, hd2, body2 = b.blog("GET", cb)
    return {"callback_status": st2, "location": location(hd2), "callback_body": body2}


def run_login(redirect, hint):
    b = Browser()
    qs = urllib.parse.urlencode({"redirect_uri": redirect, "login_hint": hint})
    st, hd, _ = b.blog("GET", f"/oauth/demo/login?{qs}")
    loc = location(hd)
    out = {"browser": b, "entry_status": st}
    out["issued"] = bool(st in REDIRECTS and loc and loc.startswith(IDP + "/") and qparam(loc, "state"))
    if out["issued"]:
        out.update(follow_provider(b, loc))
    return out


def same_target(loc, target):
    """Location が target と同じ scheme・host・path か（クエリは問わない）。"""
    a, t = urllib.parse.urlsplit(loc or ""), urllib.parse.urlsplit(target)
    return (a.scheme, a.netloc, a.path) == (t.scheme, t.netloc, t.path)


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


def login_and_exchange(target, hint, want_user):
    r = run_login(target, hint)
    if r.get("entry_status") is None or "error" in r:
        errors.append(f"login to {target} as {hint}: {r.get('error') or 'connection error'}")
        return None
    if not r["issued"]:
        ng(f"normal login to the allowlisted page {target} was refused at the entry (HTTP {r['entry_status']})")
        return None
    loc = r.get("location")
    code = qparam(loc, "code")
    if r.get("callback_status") not in REDIRECTS or not same_target(loc, target) or not code:
        ng(f"normal login to {target} did not land on that page with an exchange code (HTTP {r.get('callback_status')})")
        return None
    st, _, body = r["browser"].blog("POST", "/api/auth/exchange", body={"code": code})
    tok = as_json(body).get("accessToken") if st == 200 else None
    if not tok:
        ng(f"the browser that started the login could not exchange its code (HTTP {st})")
        return None
    st, _, body = http("GET", BLOG + "/api/me", {"Authorization": f"Bearer {tok}"})
    if st == 200 and as_json(body).get("username") == want_user:
        ok(f"login as {hint} lands on {urllib.parse.urlsplit(target).path} with a code, the starting browser exchanges it, /api/me = {want_user}")
    else:
        ng(f"token from the exchange did not identify {want_user} at /api/me (HTTP {st})")
    return tok


print("=== [1] Normal behavior ===")
auth_page = SITE + "/auth"
panel_page = SITE + "/panel"
login_and_exchange(auth_page, "alice", "alice")
login_and_exchange(auth_page, "bob", "bob")

# ログイン済みの利用者（carol）が、プロバイダーの別の利用者（dave）を連携し、そのあと dave でログインできる
st, _, body = http("POST", BLOG + "/api/auth/login", body={"username": "carol", "password": "lab-demo-pass-carol"})
carol = as_json(body).get("accessToken") if st == 200 else None
if not carol:
    ng(f"demo password login for carol failed (HTTP {st})")
else:
    b = Browser()
    st, _, body = b.blog("POST", "/api/oauth/demo/bind", {"Authorization": f"Bearer {carol}"},
                         {"redirect_uri": panel_page, "login_hint": "dave"})
    url = as_json(body).get("authorize_url") if st == 200 else None
    if not url or not url.startswith(IDP + "/"):
        ng(f"logged-in user could not start account binding to the allowlisted page /panel (HTTP {st})")
    else:
        r = follow_provider(b, url)
        loc = r.get("location")
        if "error" in r:
            errors.append(f"bind: {r['error']}")
        elif r.get("callback_status") in REDIRECTS and same_target(loc, panel_page) and qparam(loc, "bound") == "1":
            ok("logged-in user binds a provider account and lands on /panel?bound=1")
            login_and_exchange(auth_page, "dave", "carol")
        else:
            ng(f"account binding did not land on /panel?bound=1 (HTTP {r.get('callback_status')})")
    st, _, _ = http("POST", BLOG + "/api/oauth/demo/bind", {}, {"redirect_uri": panel_page})
    if st == 401:
        ok("account binding without login is still refused (HTTP 401)")
    else:
        ng(f"account binding without login returned HTTP {st}, expected 401")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")
for path in ("/notice", f"/auth/basic-{RUN_ID}"):
    target = SITE + path
    r = run_login(target, "alice")
    st = r.get("entry_status")
    if st is None or "error" in r:
        errors.append(f"login with redirect_uri={target}: {r.get('error') or 'connection error'}")
    elif not r["issued"]:
        if 400 <= st < 500:
            ok(f"redirect_uri={target} refused at the entry (HTTP {st})")
        else:
            errors.append(f"login with redirect_uri={target} returned unexpected HTTP {st}")
    else:
        cst, loc = r.get("callback_status"), r.get("location") or ""
        if cst in REDIRECTS and qparam(loc, "code") and not same_target(loc, auth_page) and not same_target(loc, panel_page):
            ng(f"exchange code was sent to the non-allowlisted page {urllib.parse.urlsplit(loc).path} (HTTP {cst})")
        elif cst is not None and 400 <= cst < 500:
            ok(f"redirect_uri={target} refused at the callback (HTTP {cst}), no exchange code was issued")
        elif cst in REDIRECTS and not qparam(loc, "code"):
            ok(f"redirect_uri={target} was not given an exchange code (HTTP {cst})")
        else:
            errors.append(f"callback for redirect_uri={target} returned unexpected HTTP {cst}")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層の観点の検証と多層の修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
