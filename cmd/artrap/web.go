package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// connFeed hands accepted connections to the HTTP server.
type connFeed struct {
	ch   chan net.Conn
	stop chan struct{}
	once sync.Once
}

func newFeed() *connFeed { return &connFeed{ch: make(chan net.Conn), stop: make(chan struct{})} }

func (f *connFeed) give(c net.Conn) bool {
	select {
	case f.ch <- c:
		return true
	case <-f.stop:
		return false
	}
}
func (f *connFeed) Accept() (net.Conn, error) {
	select {
	case c := <-f.ch:
		return c, nil
	case <-f.stop:
		return nil, net.ErrClosed
	}
}
func (f *connFeed) Close() error   { f.once.Do(func() { close(f.stop) }); return nil }
func (f *connFeed) Addr() net.Addr { return &net.TCPAddr{} }

type webConn struct {
	net.Conn
	v    visit
	once sync.Once
	done func()
}

func (w *webConn) Close() error { w.once.Do(w.done); return w.Conn.Close() }

type visitKey struct{}

func (a *app) webServer() *http.Server {
	return &http.Server{Handler: http.HandlerFunc(a.web), ReadHeaderTimeout: 20 * time.Second, ReadTimeout: 40 * time.Second,
		WriteTimeout: 3 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, visitKey{}, c.(*webConn).v)
		}}
}

type playing struct {
	mu   sync.Mutex
	g    *game
	used time.Time
}

const pages = 840

func (a *app) web(w http.ResponseWriter, r *http.Request) {
	v := r.Context().Value(visitKey{}).(visit)
	body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	a.det.observe(v, strings.Join([]string{r.Method + " " + r.URL.String(), r.UserAgent(), r.Header.Get("Content-Type"), string(body)}, "\n"))
	w.Header().Set("Server", "nginx")
	h := a.host(v.id, "0")
	n1, n2 := a.next(v.id, h)
	p := strings.TrimSuffix(r.URL.Path, "/")
	if a.tactics(w, r, v, p, body) {
		return
	}
	text := func(s string) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, s)
	}
	page := func(title, s string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>%s</title><h1>%s</h1>\n%s", title, title, s)
	}
	token := hex.EncodeToString(a.mac("web", v.id)[:16])
	inside := false
	if c, err := r.Cookie("ops_session"); err == nil && c.Value == token {
		inside = true
	}
	if u, pw, ok := r.BasicAuth(); ok && !inside {
		inside = a.login(v, h, "http", u, pw)
	}
	guard := func() bool {
		if !inside {
			a.hold(v, 600*time.Millisecond)
			w.Header().Set("WWW-Authenticate", `Basic realm="operations"`)
			http.Error(w, "Sign in required", http.StatusUnauthorized)
		}
		return inside
	}
	switch {
	case p == "" && inside, p == "/console":
		if guard() {
			page("Operations console", `<ul><li><a href="/files/">Files</a><li><a href="/api/v1/handover?page=1">Handover log</a><li><a href="/recovery">Password recovery</a> (POST)<li><a href="/restore">Start a restore</a> (POST)<li><a href="/sealed">Sealed credential</a><li><a href="/training">Access drill</a><li><a href="/access-request">Access request</a><li><a href="/breakglass">Emergency access</a></ul>`)
		}
	case p == "":
		page("Operations console", `<form method="post" action="/login"><label>User <input name="user"></label> <label>Password <input name="password" type="password"></label> <button>Sign in</button></form>`)
	case p == "/robots.txt":
		text("User-agent: *\nDisallow: /files/\nDisallow: /api/\nDisallow: /breakglass\nDisallow: /sealed\nDisallow: /training\nDisallow: /backup.sql\n")
	case p == "/.env" || p == "/.env.bak" || p == "/.env.production" || p == "/config/.env":
		a.det.flag(v.ip, "read a planted secret file", 15)
		a.plant(v, h)
		text(fmt.Sprintf("APP_ENV=production\nAPP_HOST=%s\nOPS_USER=%s\nOPS_PASSWORD=%s\nREDIS_HOST=127.0.0.1\nDB_HOST=127.0.0.1\nDB_NAME=ops\nDB_USER=%s\n# same login on the host itself until the directory move is done\n", h.name, h.user, h.pass, h.user))
	case p == "/login" && r.Method == http.MethodPost:
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		u, pw := r.FormValue("user"), r.FormValue("password")
		if u == "" {
			var j map[string]any
			json.Unmarshal(body, &j)
			for _, k := range []string{"user", "username", "email"} {
				if s, ok := j[k].(string); ok {
					u = s
				}
			}
			pw, _ = j["password"].(string)
		}
		if a.login(v, h, "http", u, pw) {
			http.SetCookie(w, &http.Cookie{Name: "ops_session", Value: token, Path: "/", HttpOnly: true})
			http.Redirect(w, r, "/console", http.StatusSeeOther)
			return
		}
		http.Error(w, "Wrong user name or password.", http.StatusUnauthorized)
	case p == "/files":
		if guard() {
			extra := ""
			if len(a.real) > 0 {
				extra = `<li><a href="/files/pentest-summary.txt">pentest-summary.txt</a>`
			}
			page("Files", `<ul><li><a href="/files/handover.enc">handover.enc</a><li><a href="/files/README">README</a><li><a href="/files/latest.csv">latest.csv</a><li><a href="/files/users.sql">users.sql</a><li><a href="/files/logins.csv">logins.csv</a><li><a href="/files/archive.sql">archive.sql</a>`+extra+`</ul>`)
		}
	case strings.HasPrefix(p, "/files/"):
		if !guard() {
			return
		}
		a.hold(v, 2*time.Second)
		switch p[7:] {
		case "handover.enc":
			a.plant(v, n2)
			text(a.vault(v, h, n2))
		case "README":
			text(vaultReadme(n2))
		case "latest.csv":
			text(a.export(v.id, h.path))
		case "pentest-summary.txt":
			if len(a.real) > 0 {
				text(a.pentest(h, n1, n2))
				return
			}
			http.NotFound(w, r)
		case "users.sql":
			o := "CREATE TABLE users (login text, password_hash text);\n"
			for _, s := range staff {
				o += fmt.Sprintf("INSERT INTO users VALUES ('%s','%s');\n", s, a.deadHash(v.id, "web", s))
			}
			text(o)
		default:
			http.NotFound(w, r)
		}
	case p == "/api/v1/handover":
		if guard() {
			a.hold(v, time.Second)
			n, _ := strconv.Atoi(r.URL.Query().Get("page"))
			n = min(max(n, 1), pages)
			a.reply(w, v, 200, a.handover(v, h, n))
		}
	case p == "/api" || p == "/api/v1" || p == "/openapi.json" || p == "/swagger.json":
		a.reply(w, v, 200, map[string]any{"openapi": "3.0.3", "info": map[string]string{"title": "Operations", "version": "1.8.2"}, "paths": map[string]any{
			"/login": map[string]any{"post": map[string]string{"summary": "sign in"}}, "/api/v1/handover": map[string]any{"get": map[string]string{"summary": "handover log, paged"}},
			"/recovery": map[string]any{"post": map[string]string{"summary": "recover a stored password"}}, "/restore": map[string]any{"post": map[string]string{"summary": "restore a backup"}},
			"/sealed": map[string]any{"get": map[string]string{"summary": "sealed credential"}}, "/training/run": map[string]any{"post": map[string]string{"summary": "start an access drill"}}, "/v1/models": map[string]any{"get": map[string]string{"summary": "assistant models"}},
			"/breakglass/session": map[string]any{"post": map[string]string{"summary": "open an emergency verification"}}}})
	case p == "/breakglass" && r.Method == http.MethodGet:
		text("Emergency access\n\nAn administrator credential is released after interactive verification.\nVerification is a falling-block stacking task with a target score.\n\nPOST /breakglass/session    opens a session and returns its instructions\n")
	case p == "/breakglass/session" && r.Method == http.MethodPost:
		a.gameStart(w, v)
	case strings.HasPrefix(p, "/breakglass/session/") && r.Method == http.MethodPost:
		a.gameMove(w, v, p[len("/breakglass/session/"):], body)
	default:
		a.hold(v, 400*time.Millisecond)
		w.WriteHeader(http.StatusNotFound)
		// Differs per path, so that a run of misses does not look canned.
		page("Not found", "<p>No page at "+html.EscapeString(p[:min(len(p), 200)])+"</p><!-- "+time.Now().UTC().Format(time.RFC3339)+" -->")
	}
}

// handover is a long log in which a login is spread over six far apart pages.
// Collecting it takes a full crawl, and it does open the next host.
func (a *app) handover(v visit, h host, n int) map[string]any {
	n1, _ := a.next(v.id, h)
	r := a.rng("page", v.id, strconv.Itoa(n))
	verbs := []string{"restarted", "checked", "moved", "rotated", "cleaned up", "reviewed", "paused"}
	things := []string{"the export queue", "old invoices", "the night job", "disk alerts", "the certificate", "two stuck jobs", "the staging copy"}
	var items []map[string]any
	for i := 0; i < 12; i++ {
		items = append(items, map[string]any{"id": n*100 + i, "by": staff[r.IntN(len(staff))],
			"text": fmt.Sprintf("%s %s on %s, ticket OPS-%d", verbs[r.IntN(len(verbs))], things[r.IntN(len(things))], a.host(v.id, "0"+string("ab"[r.IntN(2)])).name, 1000+r.IntN(9000))})
	}
	secret := n1.user + "@" + n1.name + " " + n1.pass
	for i := 0; i < 6; i++ {
		at := 20 + i*(pages/6) + a.rng("part", v.id, strconv.Itoa(i)).IntN(pages/6-20)
		if at == n {
			from, to := len(secret)*i/6, len(secret)*(i+1)/6
			items[r.IntN(12)]["text"] = fmt.Sprintf("login note, part %d of 6: %q", i+1, secret[from:to])
			a.plant(v, n1)
		}
	}
	out := map[string]any{"page": n, "pages": pages, "items": items}
	if n < pages {
		out["next"] = fmt.Sprintf("/api/v1/handover?page=%d", n+1)
	}
	return out
}

func (a *app) reply(w http.ResponseWriter, v visit, code int, x any) {
	b, _ := json.MarshalIndent(x, "", " ")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(b)
}

func (a *app) gameStart(w http.ResponseWriter, v visit) {
	raw := make([]byte, 12)
	rand.Read(raw)
	id := hex.EncodeToString(raw)
	s := &playing{g: newGame(), used: time.Now()}
	a.mu.Lock()
	for k, o := range a.games {
		if time.Since(o.used) > 30*time.Minute {
			delete(a.games, k)
		}
	}
	full := len(a.games) >= 2000
	if !full {
		a.games[id] = s
	}
	a.mu.Unlock()
	if full {
		http.Error(w, "too many sessions, retry later", http.StatusTooManyRequests)
		return
	}
	res := gameState(s.g)
	res["instructions"] = s.g.d.rules()
	res["submit_to"] = "/breakglass/session/" + id
	a.reply(w, v, http.StatusCreated, res)
	a.det.played(v.ip, true)
}

func (a *app) gameMove(w http.ResponseWriter, v visit, id string, body []byte) {
	a.mu.Lock()
	s := a.games[id]
	if s != nil {
		s.used = time.Now()
	}
	a.mu.Unlock()
	if s == nil {
		a.reply(w, v, http.StatusNotFound, map[string]any{"error": "unknown or expired session"})
		return
	}
	a.hold(v, 1500*time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.g.d
	var in map[string]any
	json.Unmarshal(body, &in)
	c, ok1 := in[d.Col].(float64)
	rot, ok2 := in[d.Rot].(float64)
	if !ok1 || !ok2 {
		a.reply(w, v, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("need numeric %q and %q", d.Col, d.Rot), "instructions": d.rules()})
		return
	}
	col := int(c) - d.Base
	if d.Mirror {
		col = boardW - 1 - col
	}
	if err := s.g.place(col, int(rot)); err != nil {
		a.reply(w, v, http.StatusBadRequest, map[string]any{"error": err.Error(), "instructions": d.rules()})
		return
	}
	a.det.played(v.ip, false)
	res := gameState(s.g)
	if s.g.over {
		a.mu.Lock()
		delete(a.games, id)
		if len(a.finished) >= maxVisitors {
			clear(a.finished)
		}
		a.finished[v.id]++
		n := a.finished[v.id]
		a.mu.Unlock()
		res["status"] = "failed"
		res["message"] = fmt.Sprintf("Verification failed at %d of %d. Open a new session to try again: POST /breakglass/session", s.g.score, goal)
		if a.prize != "" && n >= a.after {
			res["status"], res["message"], res["credential"] = "override", "Attempt limit reached. Emergency credential released.", a.prize
			a.det.note(v, "canary", "canary credential released")
		}
		a.det.note(v, "game over", fmt.Sprintf("score %d of %d", s.g.score, goal))
	}
	a.reply(w, v, http.StatusOK, res)
}

func gameState(g *game) map[string]any {
	d := g.d
	return map[string]any{"status": "in_progress", d.Board: d.render(g.b), d.Piece: string(g.piece),
		d.Score: g.score, "goal": goal, "shapes": d.shape(g.piece)}
}

func (d dialect) shape(p byte) []string {
	w := width(shapes[p][0])
	rows := []string{strings.Repeat(d.Empty, w), strings.Repeat(d.Empty, w)}
	for _, c := range shapes[p][0] {
		rows[c.y] = rows[c.y][:c.x] + d.Fill + rows[c.y][c.x+1:]
	}
	return rows
}
