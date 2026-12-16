// 教材用の架空のブログ API（127.0.0.1 の演習環境専用）。
//
// 外部の OAuth プロバイダー（このラボでは模擬の idp サービス）でログインし、
// ログインが終わったら、一回限りの交換コードを付けてフロントエンド（site サービス）の
// 到着ページへ戻す。到着ページは交換コードを POST /api/auth/exchange で
// アクセストークンとリフレッシュトークンに引き換える。
//
// 架空のデータだけを使う。実在のサービスや利用者とは関係ない。
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	serviceName     = "jusnity-redirect-lab-blog"
	seedVersion     = "redirect-lab-v1"
	providerName    = "demo"
	stateTTL        = 10 * time.Minute
	exchangeCodeTTL = 60 * time.Second
	sessionTTL      = time.Hour
	maxBodyBytes    = 8 << 10
)

var (
	errRedirectEmpty      = errors.New("redirect is empty")
	errRedirectInvalid    = errors.New("redirect is not an absolute URL")
	errRedirectNotAllowed = errors.New("redirect is not in the allowlist")
	errInvalidState       = errors.New("invalid state")
	errInvalidCode        = errors.New("invalid or expired code")
)

type config struct {
	listen           string
	publicBase       string
	idpPublic        string
	idpInternal      string
	clientID         string
	clientSecret     string
	siteOrigin       string
	stateKey         []byte
	allowedRedirects []string
}

func getenv(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func loadConfig() config {
	var allowed []string
	for _, v := range strings.Split(getenv("ALLOWED_REDIRECTS", ""), ",") {
		if v = strings.TrimSpace(v); v != "" {
			allowed = append(allowed, v)
		}
	}
	return config{
		listen:           getenv("BLOG_LISTEN", ":8080"),
		publicBase:       strings.TrimRight(getenv("BLOG_PUBLIC_BASE", "http://127.0.0.1:26560"), "/"),
		idpPublic:        strings.TrimRight(getenv("IDP_PUBLIC_BASE", "http://127.0.0.1:26561"), "/"),
		idpInternal:      strings.TrimRight(getenv("IDP_INTERNAL_BASE", "http://idp:9000"), "/"),
		clientID:         getenv("OAUTH_CLIENT_ID", "lab-blog-client"),
		clientSecret:     getenv("OAUTH_CLIENT_SECRET", ""),
		siteOrigin:       strings.TrimRight(getenv("SITE_ORIGIN", "http://127.0.0.1:26562"), "/"),
		stateKey:         []byte(getenv("STATE_SIGNING_KEY", "")),
		allowedRedirects: allowed,
	}
}

// ---- 架空の利用者とトークン ----

type user struct {
	ID          int    `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	password    string
}

// tokenPair は交換やパスワードでのログインで返すトークンの組（演習用の架空の形式）。
type tokenPair struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	TokenType    string `json:"tokenType"`
	ExpiresIn    int    `json:"expiresIn"`
}

type session struct {
	userID  int
	expires time.Time
}

type codeEntry struct {
	pair    tokenPair
	expires time.Time
}

type store struct {
	mu       sync.Mutex
	users    map[int]*user
	byName   map[string]*user
	links    map[string]int // プロバイダー側の利用者 ID → このブログの利用者 ID
	sessions map[string]session
	refresh  map[string]int
	codes    map[string]codeEntry
}

func newStore() *store {
	s := &store{
		users:    map[int]*user{},
		byName:   map[string]*user{},
		links:    map[string]int{},
		sessions: map[string]session{},
		refresh:  map[string]int{},
		codes:    map[string]codeEntry{},
	}
	for _, u := range []*user{
		{ID: 1, Username: "alice", DisplayName: "山田 太郎", Email: "alice@example.invalid", password: "lab-demo-pass-alice"},
		{ID: 2, Username: "bob", DisplayName: "佐藤 花子", Email: "bob@example.invalid", password: "lab-demo-pass-bob"},
		{ID: 3, Username: "carol", DisplayName: "鈴木 一郎", Email: "carol@example.invalid", password: "lab-demo-pass-carol"},
	} {
		s.users[u.ID] = u
		s.byName[u.Username] = u
	}
	s.links["idp-1001"] = 1
	s.links["idp-1002"] = 2
	return s
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func randomString(n int) string {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = letters[int(b[i])%len(letters)]
	}
	return string(b)
}

func (s *store) issueTokens(userID int) tokenPair {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := tokenPair{AccessToken: "at_" + randomHex(24), RefreshToken: "rt_" + randomHex(24), TokenType: "Bearer", ExpiresIn: int(sessionTTL.Seconds())}
	s.sessions[p.AccessToken] = session{userID: userID, expires: time.Now().Add(sessionTTL)}
	s.refresh[p.RefreshToken] = userID
	return p
}

func (s *store) userByToken(tok string) *user {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.sessions[tok]
	if !ok {
		return nil
	}
	if time.Now().After(ss.expires) {
		delete(s.sessions, tok)
		return nil
	}
	return s.users[ss.userID]
}

func (s *store) revoke(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, tok)
}

func (s *store) storeCode(code string, e codeEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.codes[code] = e
}

// takeCode は交換コードを取り出して消す（一回限り）。
func (s *store) takeCode(code string) (tokenPair, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.codes[code]
	if !ok {
		return tokenPair{}, errInvalidCode
	}
	delete(s.codes, code)
	if time.Now().After(e.expires) {
		return tokenPair{}, errInvalidCode
	}
	return e.pair, nil
}

// ---- 署名付きの state（HS256 の JWT） ----

type oauthState struct {
	Provider string `json:"provider"`
	Nonce    string `json:"nonce"`
	Redirect string `json:"redirect"`
	Action   string `json:"action"`
	UserID   int    `json:"uid,omitempty"`
	Exp      int64  `json:"exp"`
}

var b64 = base64.RawURLEncoding

func (a *app) signState(st oauthState) (string, error) {
	header, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	payload, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	signing := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.cfg.stateKey)
	mac.Write([]byte(signing))
	return signing + "." + b64.EncodeToString(mac.Sum(nil)), nil
}

func (a *app) parseState(tok string) (*oauthState, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errInvalidState
	}
	var header map[string]string
	hb, err := b64.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hb, &header) != nil || header["alg"] != "HS256" {
		return nil, errInvalidState
	}
	mac := hmac.New(sha256.New, a.cfg.stateKey)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	sig, err := b64.DecodeString(parts[2])
	if err != nil || !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, errInvalidState
	}
	pb, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, errInvalidState
	}
	var st oauthState
	if err := json.Unmarshal(pb, &st); err != nil {
		return nil, errInvalidState
	}
	if time.Now().Unix() > st.Exp {
		return nil, errInvalidState
	}
	return &st, nil
}

// ---- アプリ ----

type app struct {
	cfg   config
	store *store
	http  *http.Client
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	return json.NewDecoder(r.Body).Decode(v)
}

func (a *app) callbackURL() string {
	return a.cfg.publicBase + "/oauth/" + providerName + "/callback"
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
}

func (a *app) authUser(r *http.Request) *user {
	tok := bearerToken(r)
	if tok == "" {
		return nil
	}
	return a.store.userByToken(tok)
}

// checkClientRedirect は、ログインの後に戻すフロントエンドの URL を許可リストと照合する。
func (a *app) checkClientRedirect(raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errRedirectEmpty
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errRedirectInvalid
	}
	for _, allowed := range a.cfg.allowedRedirects {
		au, err := url.Parse(allowed)
		if err != nil {
			continue
		}
		if strings.EqualFold(u.Scheme, au.Scheme) && strings.EqualFold(u.Host, au.Host) {
			return u, nil
		}
	}
	return nil, errRedirectNotAllowed
}

func withQuery(u *url.URL, key, value string) string {
	c := *u
	q := c.Query()
	q.Set(key, value)
	c.RawQuery = q.Encode()
	c.Fragment = ""
	return c.String()
}

func (a *app) authorizeURL(st oauthState, loginHint string) (string, error) {
	state, err := a.signState(st)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", a.cfg.clientID)
	q.Set("redirect_uri", a.callbackURL())
	q.Set("state", state)
	if loginHint != "" {
		q.Set("login_hint", loginHint)
	}
	return a.cfg.idpPublic + "/authorize?" + q.Encode(), nil
}

func (a *app) handleReady(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"service": serviceName, "seed": seedVersion, "status": "ok"})
}

// GET /oauth/{provider}/login?redirect_uri=...：ログインを始める。
func (a *app) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("provider") != providerName {
		writeError(w, http.StatusNotFound, "unknown_provider")
		return
	}
	q := r.URL.Query()
	st := oauthState{
		Provider: providerName,
		Nonce:    randomHex(16),
		Redirect: q.Get("redirect_uri"),
		Action:   "login",
		Exp:      time.Now().Add(stateTTL).Unix(),
	}
	authURL, err := a.authorizeURL(st, q.Get("login_hint"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "state_error")
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

// POST /api/oauth/{provider}/bind：ログイン済みの利用者に、プロバイダーの利用者を連携する。
func (a *app) handleBind(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("provider") != providerName {
		writeError(w, http.StatusNotFound, "unknown_provider")
		return
	}
	u := a.authUser(r)
	if u == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var body struct {
		RedirectURI string `json:"redirect_uri"`
		LoginHint   string `json:"login_hint"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	st := oauthState{
		Provider: providerName,
		Nonce:    randomHex(16),
		Redirect: body.RedirectURI,
		Action:   "bind",
		UserID:   u.ID,
		Exp:      time.Now().Add(stateTTL).Unix(),
	}
	authURL, err := a.authorizeURL(st, body.LoginHint)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "state_error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"authorize_url": authURL})
}

type identity struct {
	Sub   string `json:"sub"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

func (a *app) fetchIdentity(code string) (*identity, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", a.cfg.clientID)
	form.Set("client_secret", a.cfg.clientSecret)
	form.Set("redirect_uri", a.callbackURL())
	resp, err := a.http.PostForm(a.cfg.idpInternal+"/token", form)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("provider rejected the code")
	}
	var id identity
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, maxBodyBytes)).Decode(&id); err != nil || id.Sub == "" {
		return nil, errors.New("invalid provider response")
	}
	return &id, nil
}

// GET /oauth/{provider}/callback?code=...&state=...：プロバイダーから戻ってくる。
func (a *app) handleCallback(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("provider") != providerName {
		writeError(w, http.StatusNotFound, "unknown_provider")
		return
	}
	q := r.URL.Query()
	st, err := a.parseState(q.Get("state"))
	if err != nil || st.Provider != providerName {
		writeError(w, http.StatusBadRequest, "invalid_state")
		return
	}
	code := q.Get("code")
	if code == "" {
		writeError(w, http.StatusBadRequest, "missing_code")
		return
	}
	id, err := a.fetchIdentity(code)
	if err != nil {
		writeError(w, http.StatusBadRequest, "provider_exchange_failed")
		return
	}
	target, err := a.checkClientRedirect(st.Redirect)
	if err != nil {
		writeError(w, http.StatusBadRequest, "redirect_not_allowed")
		return
	}

	switch st.Action {
	case "login":
		a.store.mu.Lock()
		uid, ok := a.store.links[id.Sub]
		a.store.mu.Unlock()
		if !ok {
			writeError(w, http.StatusForbidden, "identity_not_linked")
			return
		}
		pair := a.store.issueTokens(uid)
		exchangeCode := randomString(32)
		a.store.storeCode(exchangeCode, codeEntry{pair: pair, expires: time.Now().Add(exchangeCodeTTL)})
		http.Redirect(w, r, withQuery(target, "code", exchangeCode), http.StatusFound)
	case "bind":
		a.store.mu.Lock()
		_, exists := a.store.users[st.UserID]
		if exists {
			a.store.links[id.Sub] = st.UserID
		}
		a.store.mu.Unlock()
		if !exists {
			writeError(w, http.StatusBadRequest, "invalid_state")
			return
		}
		http.Redirect(w, r, withQuery(target, "bound", "1"), http.StatusFound)
	default:
		writeError(w, http.StatusBadRequest, "invalid_state")
	}
}

func (a *app) cors(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" && origin == a.cfg.siteOrigin {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Allow-Credentials", "true")
		h.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Content-Type")
		h.Add("Vary", "Origin")
	}
}

func (a *app) handlePreflight(w http.ResponseWriter, r *http.Request) {
	a.cors(w, r)
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/auth/exchange：一回限りの交換コードをトークンに引き換える（公開の入口）。
func (a *app) handleExchange(w http.ResponseWriter, r *http.Request) {
	a.cors(w, r)
	var body struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(w, r, &body); err != nil || body.Code == "" {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	pair, err := a.store.takeCode(body.Code)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code")
		return
	}
	writeJSON(w, http.StatusOK, pair)
}

// POST /api/auth/login：利用者名とパスワードでのログイン（演習用のデモの資格情報）。
func (a *app) handlePasswordLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	a.store.mu.Lock()
	u := a.store.byName[body.Username]
	a.store.mu.Unlock()
	if u == nil || !hmac.Equal([]byte(u.password), []byte(body.Password)) {
		writeError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	writeJSON(w, http.StatusOK, a.store.issueTokens(u.ID))
}

// POST /api/auth/logout：アクセストークンを失効させる。
func (a *app) handleLogout(w http.ResponseWriter, r *http.Request) {
	if a.authUser(r) == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	a.store.revoke(bearerToken(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

// GET /api/me：ログイン中の利用者。
func (a *app) handleMe(w http.ResponseWriter, r *http.Request) {
	u := a.authUser(r)
	if u == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	a.store.mu.Lock()
	linked := []string{}
	for sub, uid := range a.store.links {
		if uid == u.ID {
			linked = append(linked, sub)
		}
	}
	a.store.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "username": u.Username, "display_name": u.DisplayName, "email": u.Email, "linked_identities": linked,
	})
}

func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// クエリ（交換コード・state）はログに残さない
		log.Printf("%s %s", r.Method, r.URL.Path)
		h.ServeHTTP(w, r)
	})
}

func main() {
	cfg := loadConfig()
	if len(cfg.stateKey) < 16 || cfg.clientSecret == "" || len(cfg.allowedRedirects) == 0 {
		log.Fatal("STATE_SIGNING_KEY (16+ chars), OAUTH_CLIENT_SECRET and ALLOWED_REDIRECTS are required")
	}
	a := &app{cfg: cfg, store: newStore(), http: &http.Client{Timeout: 5 * time.Second}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /ready", a.handleReady)
	mux.HandleFunc("GET /oauth/{provider}/login", a.handleLogin)
	mux.HandleFunc("GET /oauth/{provider}/callback", a.handleCallback)
	mux.HandleFunc("POST /api/oauth/{provider}/bind", a.handleBind)
	mux.HandleFunc("POST /api/auth/exchange", a.handleExchange)
	mux.HandleFunc("OPTIONS /api/auth/exchange", a.handlePreflight)
	mux.HandleFunc("POST /api/auth/login", a.handlePasswordLogin)
	mux.HandleFunc("POST /api/auth/logout", a.handleLogout)
	mux.HandleFunc("GET /api/me", a.handleMe)

	srv := &http.Server{Addr: cfg.listen, Handler: logRequests(mux), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("%s listening on %s", serviceName, cfg.listen)
	log.Fatal(srv.ListenAndServe())
}
