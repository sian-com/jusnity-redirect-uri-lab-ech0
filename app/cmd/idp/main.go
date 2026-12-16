// 教材用の模擬 OAuth プロバイダー（127.0.0.1 の演習環境専用）。
//
// 同意の画面は省き、login_hint で選んだ架空の利用者として、すぐに認可コードを発行する。
// 登録済みのクライアントの戻り先（ブログのコールバック）とは完全一致で照合する。
// 実在のプロバイダーの API・画面・利用者とは関係ない。
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	serviceName = "jusnity-redirect-lab-idp"
	codeTTL     = 60 * time.Second
)

type identity struct {
	Sub   string `json:"sub"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

// 架空の利用者（login_hint で選ぶ）
var identities = map[string]identity{
	"alice": {Sub: "idp-1001", Name: "山田 太郎", Email: "alice@example.invalid"},
	"bob":   {Sub: "idp-1002", Name: "佐藤 花子", Email: "bob@example.invalid"},
	"dave":  {Sub: "idp-1003", Name: "伊藤 美咲", Email: "dave@example.invalid"},
}

type grant struct {
	id      identity
	expires time.Time
}

type provider struct {
	clientID       string
	clientSecret   string
	clientRedirect string
	mu             sync.Mutex
	codes          map[string]grant
}

func getenv(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// GET /authorize：認可コードを発行して、登録済みのコールバックへ戻す。
func (p *provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != p.clientID {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	// 登録済みの戻り先と、文字列の完全一致で照合する
	if q.Get("redirect_uri") != p.clientRedirect {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_redirect_uri"})
		return
	}
	hint := q.Get("login_hint")
	if hint == "" {
		hint = "alice"
	}
	id, ok := identities[hint]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown_user"})
		return
	}
	code := "idpc_" + randomHex(16)
	p.mu.Lock()
	p.codes[code] = grant{id: id, expires: time.Now().Add(codeTTL)}
	p.mu.Unlock()

	target, _ := url.Parse(p.clientRedirect)
	v := url.Values{}
	v.Set("code", code)
	if s := q.Get("state"); s != "" {
		v.Set("state", s)
	}
	target.RawQuery = v.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// POST /token：認可コードを利用者の情報に引き換える（ブログのサーバーからだけ呼ばれる）。
func (p *provider) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" ||
		r.PostForm.Get("client_id") != p.clientID ||
		!hmac.Equal([]byte(r.PostForm.Get("client_secret")), []byte(p.clientSecret)) ||
		r.PostForm.Get("redirect_uri") != p.clientRedirect {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	code := r.PostForm.Get("code")
	p.mu.Lock()
	g, ok := p.codes[code]
	delete(p.codes, code)
	p.mu.Unlock()
	if !ok || time.Now().After(g.expires) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	writeJSON(w, http.StatusOK, g.id)
}

func main() {
	p := &provider{
		clientID:       getenv("IDP_CLIENT_ID", "lab-blog-client"),
		clientSecret:   getenv("IDP_CLIENT_SECRET", ""),
		clientRedirect: getenv("IDP_CLIENT_REDIRECT", ""),
		codes:          map[string]grant{},
	}
	if p.clientSecret == "" || p.clientRedirect == "" {
		log.Fatal("IDP_CLIENT_SECRET and IDP_CLIENT_REDIRECT are required")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"service": serviceName, "status": "ok"})
	})
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	listen := getenv("IDP_LISTEN", ":9000")
	srv := &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("%s listening on %s", serviceName, listen)
	log.Fatal(srv.ListenAndServe())
}
