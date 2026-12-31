package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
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
	m.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) { // Prometheus
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		d.mu.Lock()
		defer d.mu.Unlock()
		var held float64
		var conns, logins, cmds, blocked int
		for _, v := range d.v {
			held, conns, logins, cmds = held+v.Held, conns+v.Conns, logins+v.Logins, cmds+v.Commands
			if v.Blocked {
				blocked++
			}
		}
		fmt.Fprintln(w, "# HELP gospoof_alerts_total Alerts raised since start.\n# TYPE gospoof_alerts_total counter")
		for _, k := range []string{"suspicious", "automated-attacker", "artex-likely"} {
			fmt.Fprintf(w, "gospoof_alerts_total{verdict=%q} %d\n", k, d.alerts[k])
		}
		for _, x := range []struct {
			name, help string
			v          float64
		}{{"visitors", "Addresses remembered.", float64(len(d.v))}, {"connections", "Connections from them.", float64(conns)}, {"logins", "Login attempts by them.", float64(logins)},
			{"commands", "Shell commands and queries by them.", float64(cmds)}, {"over_block_score", "Addresses at or above the block score.", float64(blocked)}, {"held_seconds", "Delay served to them.", held}} {
			fmt.Fprintf(w, "# HELP gospoof_%s %s\n# TYPE gospoof_%s gauge\ngospoof_%s %g\n", x.name, x.help, x.name, x.name, x.v)
		}
	})
	m.HandleFunc("GET /blocklist.txt", func(w http.ResponseWriter, r *http.Request) { // one address per line
		w.Header().Set("Content-Type", "text/plain")
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, v := range d.v {
			if v.Blocked && d.now().Sub(v.Last) < day {
				fmt.Fprintln(w, v.IP)
			}
		}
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
