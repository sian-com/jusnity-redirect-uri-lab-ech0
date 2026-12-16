#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：許可された到着ページへのログイン（交換コードの発行・交換・利用者の確認）と、
#      ログイン済みの利用者のアカウント連携が壊れていないこと（連携の入口の認証も維持）
#      到着ページ（/auth・/panel）そのものを取得し、200 の HTML で返ること、ログインの到着ページに
#      交換の呼び出し（/api/auth/exchange）が残っていることを確かめる（ページのスクリプトは実行しない）
#      ブラウザ役は、Cookie をブラウザと同じ規則（Path・Domain・Secure・SameSite・失効）で送り、
#      到着ページの交換の要求を、ブラウザと同じ CORS の条件（プリフライトと資格情報つきの応答）で再現して確かめる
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
import ipaddress, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request
from email.utils import parsedate_to_datetime
from http.client import HTTPException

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
    except (urllib.error.URLError, OSError, HTTPException) as e:
        return None, None, f"connection error: {e}"


def as_json(body):
    try:
        v = json.loads(body)
    except (TypeError, ValueError):
        return {}
    return v if isinstance(v, dict) else {}


def _is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _trustworthy(u):
    """https か、ループバック（localhost・127.0.0.0/8・::1）なら安全な接続とみなす（主要ブラウザと同じ）。"""
    if u.scheme == "https":
        return True
    h = (u.hostname or "").lower()
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _default_path(path):
    if not path.startswith("/") or path.count("/") == 1:
        return "/"
    return path[:path.rfind("/")]


def _path_match(req_path, cookie_path):
    if req_path == cookie_path:
        return True
    return req_path.startswith(cookie_path) and (cookie_path.endswith("/") or req_path[len(cookie_path)] == "/")


def _domain_match(host, domain):
    return host == domain or (not _is_ip(host) and host.endswith("." + domain))


def _site(url):
    """scheme と登録可能ドメイン（IP アドレスと localhost はホストそのもの。ポートは問わない）。"""
    u = urllib.parse.urlsplit(url)
    h = (u.hostname or "").lower()
    if not _is_ip(h) and "." in h:
        h = ".".join(h.split(".")[-2:])
    return u.scheme, h


class Browser:
    """ブログ API の Cookie を、ブラウザと同じ規則で保存・送信するブラウザ役。
    Path（前方一致・省略時は要求のディレクトリ）・Domain・Secure・HttpOnly・SameSite・Max-Age・Expires・
    __Host- / __Secure- の接頭辞を扱う。SameSite=None で Secure の無い Cookie は、主要ブラウザと同じく捨てる。"""

    def __init__(self):
        self.cookies = []

    def _live(self):
        now = time.time()
        return [c for c in self.cookies if c["expires"] is None or c["expires"] > now]

    @property
    def jar(self):
        return {c["name"]: c["value"] for c in self._live()}

    def absorb(self, url, headers):
        if headers is None:
            return
        u = urllib.parse.urlsplit(url)
        host, now = (u.hostname or "").lower(), time.time()
        for sc in headers.get_all("Set-Cookie") or []:
            parts = sc.split(";")
            name, eq, value = parts[0].partition("=")
            name, value = name.strip(), value.strip()
            if not eq or not name:
                continue
            attrs = {}
            for a in parts[1:]:
                k, _, v = a.partition("=")
                attrs[k.strip().lower()] = v.strip()
            expires = None
            if "max-age" in attrs:
                try:
                    ma = int(attrs["max-age"])
                    expires = now + ma if ma > 0 else 0
                except ValueError:
                    pass
            elif "expires" in attrs:
                try:
                    expires = parsedate_to_datetime(attrs["expires"]).timestamp()
                except (TypeError, ValueError, IndexError, OverflowError):
                    pass
            domain = attrs.get("domain", "").lstrip(".").lower()
            if domain:
                if not _domain_match(host, domain):
                    continue
                host_only = False
            else:
                domain, host_only = host, True
            path = attrs.get("path", "")
            if not path.startswith("/"):
                path = _default_path(u.path or "/")
            secure = "secure" in attrs
            samesite = attrs.get("samesite", "").lower()
            if samesite not in ("strict", "lax", "none"):
                samesite = "lax"
            if (secure and not _trustworthy(u)) or (samesite == "none" and not secure):
                continue
            if (name.startswith("__Secure-") and not secure) or (
                    name.startswith("__Host-") and (not secure or not host_only or path != "/")):
                continue
            self.cookies = [c for c in self.cookies if (c["name"], c["domain"], c["path"]) != (name, domain, path)]
            if expires is not None and expires <= now:
                continue
            self.cookies.append({"name": name, "value": value, "domain": domain, "host_only": host_only,
                                 "path": path, "secure": secure, "samesite": samesite, "expires": expires})

    def cookie_header(self, url, initiator=None, navigation=False, method="GET"):
        u = urllib.parse.urlsplit(url)
        host = (u.hostname or "").lower()
        cross = initiator is not None and _site(initiator) != _site(url)
        out = []
        for c in self._live():
            if (c["host_only"] and host != c["domain"]) or (not c["host_only"] and not _domain_match(host, c["domain"])):
                continue
            if not _path_match(u.path or "/", c["path"]) or (c["secure"] and not _trustworthy(u)):
                continue
            if cross and (c["samesite"] == "strict" or (c["samesite"] == "lax" and not (navigation and method == "GET"))):
                continue
            out.append(c)
        out.sort(key=lambda c: -len(c["path"]))
        return "; ".join(f"{c['name']}={c['value']}" for c in out)

    def blog(self, method, path_or_url, headers=None, body=None, initiator=None, navigation=False):
        url = path_or_url if path_or_url.startswith("http") else BLOG + path_or_url
        h = dict(headers or {})
        cookie = self.cookie_header(url, initiator, navigation, method)
        if cookie:
            h["Cookie"] = cookie
        st, hd, b = http(method, url, h, body)
        self.absorb(url, hd)
        return st, hd, b


def _origin(url):
    u = urllib.parse.urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


def _cors_ok(hd, origin, preflight=False):
    if hd is None or hd.get("Access-Control-Allow-Origin") != origin or hd.get("Access-Control-Allow-Credentials") != "true":
        return False
    if preflight:
        allowed = [v.strip().lower() for v in (hd.get("Access-Control-Allow-Headers") or "").split(",")]
        return "content-type" in allowed
    return True


def exchange_from_landing(b, code, landing):
    """到着ページの JS と同じ形（credentials: "include" の fetch、Content-Type: application/json）で交換する。
    ブラウザと同じく、別オリジンならプリフライトと本体の応答の CORS を確かめ、満たさなければページは結果を読めない。"""
    origin, url = _origin(landing), BLOG + "/api/auth/exchange"
    if origin != BLOG:
        st, hd, _ = http("OPTIONS", url, {"Origin": origin, "Access-Control-Request-Method": "POST",
                                          "Access-Control-Request-Headers": "content-type"})
        if st is None or not (200 <= st < 300) or not _cors_ok(hd, origin, preflight=True):
            return st, None, "CORS preflight refused"
    st, hd, body = b.blog("POST", url, {"Origin": origin}, {"code": code}, initiator=landing)
    if origin != BLOG and not _cors_ok(hd, origin):
        return st, None, "CORS response not readable by the page"
    return st, (as_json(body).get("accessToken") if st == 200 else None), None


EXCHANGE_PATH = "/api/auth/exchange"


def _scripts(html):
    """HTML のコメントを除いた後の script 要素を (src 属性, 中身) の組で返す。"""
    html = re.sub(r"(?s)<!--.*?-->", " ", html or "")
    out = []
    for m in re.finditer(r"(?is)<script\b([^>]*)>(.*?)</script\s*>", html):
        src = re.search(r"""(?is)\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", m.group(1))
        out.append(((src.group(1) or src.group(2) or src.group(3) or "").strip() if src else None, m.group(2)))
    return out


def _mentions_exchange(js):
    return EXCHANGE_PATH in (js or "").replace("\\/", "/")


def exchange_call_on_page(page_url, html):
    """到着ページのインラインのスクリプトか、site・ブログ API と同じオリジンから読み込むスクリプトに、
    交換の呼び出し（/api/auth/exchange）が残っているか。外部のオリジンのスクリプトは取得しない。"""
    for src, body in _scripts(html):
        if src is None:
            if _mentions_exchange(body):
                return True
            continue
        url = urllib.parse.urljoin(page_url, src)
        if _origin(url) not in (SITE, BLOG):
            continue
        st, _, js = http("GET", url)
        if st == 200 and _mentions_exchange(js):
            return True
    return False


def landing_page_ok(url, need_exchange):
    """ブラウザが実際に開く到着ページ（交換コードや bound の付いた URL）を取得して確かめる。
    スクリプトは実行しないので、CSP でインラインのスクリプトを止めた場合などは、ここでは分からない。"""
    path = urllib.parse.urlsplit(url).path
    st, hd, html = http("GET", url)
    if st is None:
        errors.append(f"landing page {path}: no HTTP response (connection error)")
        return False
    ctype = (hd.get("Content-Type") if hd is not None else "") or ""
    if st != 200 or "text/html" not in ctype.lower():
        ng(f"landing page {path} did not answer 200 text/html (HTTP {st}, Content-Type={ctype or '(none)'})")
        return False
    if need_exchange and not exchange_call_on_page(url, html):
        ng(f"landing page {path} no longer calls {EXCHANGE_PATH} (neither inline nor from a same-origin script)")
        return False
    return True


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
    st2, hd2, body2 = b.blog("GET", cb, initiator=IDP, navigation=True)
    return {"callback_status": st2, "location": location(hd2), "callback_body": body2}


def run_login(redirect, hint):
    b = Browser()
    qs = urllib.parse.urlencode({"redirect_uri": redirect, "login_hint": hint})
    st, hd, _ = b.blog("GET", f"/oauth/demo/login?{qs}", initiator=SITE + "/", navigation=True)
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
    if not landing_page_ok(loc, need_exchange=True):
        return None
    st, tok, why = exchange_from_landing(r["browser"], code, target)
    if not tok:
        ng(f"the landing page of the browser that started the login could not exchange its code (HTTP {st}{', ' + why if why else ''})")
        return None
    st, _, body = http("GET", BLOG + "/api/me", {"Authorization": f"Bearer {tok}"})
    if st == 200 and as_json(body).get("username") == want_user:
        ok(f"login as {hint} lands on {urllib.parse.urlsplit(target).path} with a code (page 200 text/html, calls {EXCHANGE_PATH}), "
           f"the starting browser exchanges it, /api/me = {want_user}")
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
            if landing_page_ok(loc, need_exchange=False):
                ok("logged-in user binds a provider account and lands on /panel?bound=1 (page 200 text/html)")
                login_and_exchange(auth_page, "dave", "carol")
        else:
            ng(f"account binding did not land on /panel?bound=1 (HTTP {r.get('callback_status')})")
    # 連携の入口の認証：未ログイン・空の Bearer・誤ったトークン・ログアウト済みのトークンは 401 のまま
    st, _, body = http("POST", BLOG + "/api/auth/login", body={"username": "carol", "password": "lab-demo-pass-carol"})
    old = as_json(body).get("accessToken") if st == 200 else None
    st_lo = http("POST", BLOG + "/api/auth/logout", {"Authorization": f"Bearer {old}"})[0] if old else None
    if st_lo != 200:
        ng(f"logout of a second carol session failed (HTTP {st_lo})")
    cases = (("no Authorization header", {}), ("an empty Bearer", {"Authorization": "Bearer "}),
             ("a wrong token", {"Authorization": f"Bearer at_wrong-{RUN_ID}"}),
             ("a logged-out token", {"Authorization": f"Bearer {old}"}))
    bad = []
    for label, hdr in cases:
        st, _, body = http("POST", BLOG + "/api/oauth/demo/bind", hdr, {"redirect_uri": panel_page})
        if st != 401 or as_json(body).get("authorize_url"):
            bad.append(f"{label}: HTTP {st}")
    if bad:
        ng(f"account binding without a valid login was not refused with 401 ({'; '.join(bad)})")
    else:
        ok(f"account binding without a valid login is still refused with 401 ({len(cases)} cases)")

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
