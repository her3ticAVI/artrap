package main

import (
	_ "embed"
	"encoding/json"
	"net"
	"net/http"
	"time"
)

//go:embed dashboard.html
var dashboardPage []byte

// dashboard only answers local names, so a web page elsewhere cannot read it
// through DNS tricks.
func dashboard(d *detector) *http.Server {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
		w.Write(dashboardPage)
	})
	m.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		vs, es := d.state()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"visitors": vs, "events": es})
	})
	return &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			h = r.Host
		}
		if h != "localhost" && h != "127.0.0.1" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		m.ServeHTTP(w, r)
	})}
}
