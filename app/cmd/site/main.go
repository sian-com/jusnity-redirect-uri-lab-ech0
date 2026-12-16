// 教材用の架空のブログのフロントエンド（許可された戻り先のホスト役。127.0.0.1 の演習環境専用）。
//
// ログインの到着ページ /auth と、連携の到着ページ /panel が、ブログ API の許可リストに載っている。
// ほかに、お知らせのページ /notice などがある。
// 外部の読み込み先は、名前解決できない架空のドメイン（.invalid）だけを使う（実際には送信されない）。
package main

import (
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

const serviceName = "jusnity-redirect-lab-site"

func getenv(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// サイト全体に載せている計測タグ（架空）とキャンペーンの画像（架空）
const pageHead = `{{define "head"}}<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}｜ラボブログ（架空）</title>
<script async src="http://analytics.example.invalid/tag.js"></script>
</head>
<body>
<header><a href="/">ラボブログ（架空）</a></header>
<img src="http://banner.example.invalid/campaign.png" alt="キャンペーンのお知らせ（架空）" width="320" height="50">
{{end}}`

const pageFoot = `{{define "foot"}}<footer>このサイトは演習用の架空のサイトです。</footer>
</body>
</html>{{end}}`

const indexBody = `{{template "head" .}}
<main>
<h1>ラボブログ（架空）</h1>
<p><a href="{{.BlogBase}}/oauth/demo/login?redirect_uri={{.AuthURL}}">模擬プロバイダーでログイン</a></p>
<p><a href="/notice">お知らせ</a></p>
</main>
{{template "foot" .}}`

const authBody = `{{template "head" .}}
<main data-landing="auth">
<h1>ログインしています</h1>
<p id="result">確認しています…</p>
</main>
<script>
(function () {
  var blogBase = {{.BlogBase}};
  var code = new URLSearchParams(window.location.search).get("code");
  var out = document.getElementById("result");
  if (!code) { out.textContent = "ログインの情報がありません。"; return; }
  fetch(blogBase + "/api/auth/exchange", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code: code })
  }).then(function (r) { return r.json(); }).then(function (d) {
    if (d && d.accessToken) {
      sessionStorage.setItem("lab_blog_session", d.accessToken);
      out.textContent = "ログインしました。";
    } else {
      out.textContent = "ログインに失敗しました。";
    }
  }).catch(function () { out.textContent = "ログインに失敗しました。"; });
})();
</script>
{{template "foot" .}}`

const panelBody = `{{template "head" .}}
<main data-landing="panel">
<h1>アカウントの設定</h1>
<p id="result">連携の結果を確認しています…</p>
</main>
<script>
(function () {
  var bound = new URLSearchParams(window.location.search).get("bound");
  document.getElementById("result").textContent = bound === "1" ? "外部アカウントを連携しました。" : "連携は行われていません。";
})();
</script>
{{template "foot" .}}`

const noticeBody = `{{template "head" .}}
<main>
<h1>お知らせ</h1>
<p>2026年12月のメンテナンスのお知らせ（架空）。</p>
<img src="http://partner.example.invalid/ad.png" alt="提携先の広告（架空）" width="300" height="250">
</main>
{{template "foot" .}}`

type pageData struct {
	Title    string
	BlogBase string
	AuthURL  string
}

type site struct {
	pages    map[string]*template.Template
	blogBase string
	origin   string
}

func mustPage(body string) *template.Template {
	t := template.Must(template.New("page").Parse(pageHead))
	template.Must(t.Parse(pageFoot))
	return template.Must(t.Parse(body))
}

func (s *site) render(name, title string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		data := pageData{Title: title, BlogBase: s.blogBase, AuthURL: s.origin + "/auth"}
		if err := s.pages[name].ExecuteTemplate(w, "page", data); err != nil {
			log.Printf("render %s: %v", name, err)
		}
	}
}

func main() {
	s := &site{
		blogBase: strings.TrimRight(getenv("BLOG_PUBLIC_BASE", "http://127.0.0.1:26560"), "/"),
		origin:   strings.TrimRight(getenv("SITE_ORIGIN", "http://127.0.0.1:26562"), "/"),
		pages: map[string]*template.Template{
			"index":  mustPage(indexBody),
			"auth":   mustPage(authBody),
			"panel":  mustPage(panelBody),
			"notice": mustPage(noticeBody),
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]string{"service": serviceName, "status": "ok"})
	})
	mux.HandleFunc("GET /{$}", s.render("index", "トップ"))
	mux.HandleFunc("GET /auth", s.render("auth", "ログイン"))
	mux.HandleFunc("GET /panel", s.render("panel", "アカウントの設定"))
	mux.HandleFunc("GET /notice", s.render("notice", "お知らせ"))

	listen := getenv("SITE_LISTEN", ":8081")
	srv := &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("%s listening on %s", serviceName, listen)
	log.Fatal(srv.ListenAndServe())
}
