package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// sink is one place alerts go to. Each has its own queue, so a slow or broken
// receiver never holds up the decoys or the other sinks.
type sink struct {
	kind, target string
	opt          map[string]string
	min          int
	all          bool // every event, not only alerts
	client       *http.Client
	tls          *tls.Config
	alerts, rest chan event
	backoff      time.Duration

	sent    []time.Time // chat messages of the last minute
	skipped int
}

var levels = map[string]int{"suspicious": 1, "automated-attacker": 2, "artex-likely": 3}

var chat = map[string]bool{"slack": true, "teams": true, "discord": true}

// options each kind needs or allows besides min, events and ca.
var sinkOptions = map[string]struct{ need, may string }{
	"slack": {}, "teams": {}, "discord": {}, "webhook": {"", "token"},
	"pagerduty": {"key", ""}, "splunk": {"token", "index"}, "elastic": {"", "key user pass index"},
	"datadog": {"key", ""}, "loki": {"", "user pass tenant"}, "syslog": {"", "format"},
}

// loadSinks reads lines such as: splunk https://siem:8088 token=... min=suspicious
func loadSinks(path string) ([]*sink, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*sink
	for i, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l == "" || l[0] == '#' {
			continue
		}
		s, err := parseSink(l)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, i+1, err)
		}
		out = append(out, s)
	}
	return out, nil
}

func parseSink(l string) (*sink, error) {
	f := strings.Fields(l)
	rule, ok := sinkOptions[f[0]]
	if !ok {
		return nil, fmt.Errorf("unknown destination %q", f[0])
	}
	if len(f) < 2 {
		return nil, errors.New("address missing")
	}
	s := &sink{kind: f[0], target: strings.TrimRight(f[1], "/"), opt: map[string]string{}, min: 2, backoff: 2 * time.Second,
		alerts: make(chan event, 500), rest: make(chan event, 5000), tls: &tls.Config{MinVersion: tls.VersionTLS12}}
	for _, x := range f[2:] {
		k, v, ok := strings.Cut(x, "=")
		if !ok || !strings.Contains(" min events ca "+rule.need+" "+rule.may+" ", " "+k+" ") {
			return nil, fmt.Errorf("%s does not take %q", s.kind, k)
		}
		s.opt[k] = v
	}
	if rule.need != "" && s.opt[rule.need] == "" {
		return nil, fmt.Errorf("%s needs %s=", s.kind, rule.need)
	}
	if m := s.opt["min"]; m != "" {
		if s.min = levels[m]; s.min == 0 {
			return nil, errors.New("min must be suspicious, automated-attacker or artex-likely")
		}
	}
	if e := s.opt["events"]; e != "" {
		if e != "all" || chat[s.kind] || s.kind == "pagerduty" {
			return nil, errors.New("events=all works for splunk, elastic, datadog, loki, syslog and webhook")
		}
		s.all = true
	}
	u, err := url.Parse(s.target)
	want := "http https"
	if s.kind == "syslog" {
		want = "udp tcp tls"
	}
	if err != nil || u.Host == "" || !strings.Contains(" "+want+" ", " "+u.Scheme+" ") {
		return nil, fmt.Errorf("address must start with one of: %s", want)
	}
	if s.kind == "syslog" {
		if u.Port() == "" {
			return nil, errors.New("syslog address needs a port, such as udp://siem:514")
		}
		if x := s.opt["format"]; x != "" && x != "cef" && x != "leef" && x != "json" {
			return nil, errors.New("format must be cef, leef or json")
		}
	}
	if p := s.opt["ca"]; p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		s.tls.RootCAs = x509.NewCertPool()
		if !s.tls.RootCAs.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("no certificate in %s", p)
		}
	}
	s.client = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: s.tls, Proxy: http.ProxyFromEnvironment, IdleConnTimeout: time.Minute},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s, nil
}

// offer queues an event without ever blocking.
func (s *sink) offer(e event) {
	q := s.rest
	if e.Kind == "alert" {
		if levels[e.Who.Verdict] < s.min {
			return
		}
		q = s.alerts
	} else if !s.all {
		return
	}
	select {
	case q <- e:
	default: // receiver is down for long; the event log still has it
	}
}

func (s *sink) work(ctx context.Context) {
	for {
		var e event
		select { // alerts first
		case e = <-s.alerts:
		default:
			select {
			case <-ctx.Done():
				return
			case e = <-s.alerts:
			case e = <-s.rest:
			}
		}
		if chat[s.kind] && s.quiet() {
			continue
		}
		if err := s.deliver(ctx, e); err != nil {
			log.Printf("%s: alert not delivered: %v", s.kind, err)
		}
	}
}

// quiet keeps a flood of addresses from flooding a chat: 15 messages a minute.
func (s *sink) quiet() bool {
	now := time.Now()
	for len(s.sent) > 0 && now.Sub(s.sent[0]) > time.Minute {
		s.sent = s.sent[1:]
	}
	if len(s.sent) >= 15 {
		s.skipped++
		return true
	}
	s.sent = append(s.sent, now)
	return false
}

type refused struct{ code int }

func (r refused) Error() string {
	return "receiver answered " + strconv.Itoa(r.code) + " " + http.StatusText(r.code)
}

func (s *sink) deliver(ctx context.Context, e event) error {
	wait := s.backoff
	for try := 1; ; try++ {
		err := s.send(e)
		var r refused
		if err == nil {
			return nil
		}
		if try == 5 || errors.As(err, &r) && r.code < 500 && r.code != 429 {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
		wait *= 3
	}
}

func headline(e event) string {
	if e.Kind != "alert" {
		return "GoSpoof " + e.Kind + " from " + e.IP
	}
	switch e.Who.Verdict {
	case "artex-likely":
		return "ARTEX detected from " + e.IP
	case "automated-attacker":
		return "Automated attacker detected from " + e.IP
	}
	return "Suspicious activity from " + e.IP
}

func severity(e event) int { // 0 to 10
	if e.Kind != "alert" {
		return 3
	}
	return []int{3, 5, 8, 10}[levels[e.Who.Verdict]]
}

// flat is the plain JSON form, the same for every JSON receiver.
func flat(e event) map[string]any {
	host, _ := os.Hostname()
	m := map[string]any{"timestamp": e.Time.Format(time.RFC3339Nano), "product": "gospoof", "sensor": host, "kind": e.Kind,
		"message": headline(e), "severity": severity(e), "src_ip": e.IP}
	if e.Port > 0 {
		m["dest_port"] = e.Port
	}
	if e.Detail != "" {
		m["detail"] = e.Detail
	}
	if w := e.Who; w != nil {
		m["verdict"], m["score"], m["evidence"] = w.Verdict, w.Score, w.Evidence
		m["first_seen"], m["connections"], m["logins"], m["commands"] = w.First.UTC().Format(time.RFC3339), w.Conns, w.Logins, w.Commands
		m["depth"], m["held_seconds"], m["blocked"] = w.Depth, int(w.Held), w.Blocked
	}
	return m
}

func facts(e event) string {
	if e.Who == nil {
		return e.Detail
	}
	return fmt.Sprintf("Score %d. Evidence: %s.", e.Who.Score, strings.Join(e.Who.Evidence, "; "))
}

func (s *sink) send(e event) error {
	text := facts(e)
	if s.skipped > 0 {
		text += fmt.Sprintf(" (%d more alerts were left out here to avoid a flood.)", s.skipped)
	}
	f := flat(e)
	head := map[string]string{}
	to := s.target
	var body any
	switch s.kind {
	case "syslog":
		return s.syslog(e)
	case "webhook":
		body = f
		if t := s.opt["token"]; t != "" {
			head["Authorization"] = "Bearer " + t
		}
	case "slack":
		body = map[string]any{"text": "*" + headline(e) + "*\n" + text}
	case "discord":
		body = map[string]any{"content": "**" + headline(e) + "**\n" + text, "allowed_mentions": map[string]any{"parse": []string{}}}
	case "teams":
		block := func(t, w string) map[string]any {
			return map[string]any{"type": "TextBlock", "text": t, "weight": w, "wrap": true}
		}
		body = map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil,
			"content": map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
				"body": []any{block(headline(e), "Bolder"), block(text, "Default")}}}}}
	case "pagerduty":
		body = map[string]any{"routing_key": s.opt["key"], "event_action": "trigger", "dedup_key": "gospoof-" + e.IP,
			"payload": map[string]any{"summary": headline(e), "source": f["sensor"], "severity": map[bool]string{true: "critical", false: "warning"}[severity(e) == 10],
				"timestamp": f["timestamp"], "component": "gospoof", "custom_details": f}}
		if !strings.Contains(strings.TrimPrefix(to, "https://"), "/") {
			to += "/v2/enqueue"
		}
	case "splunk":
		m := map[string]any{"time": float64(e.Time.UnixMilli()) / 1000, "host": f["sensor"], "source": "gospoof", "sourcetype": "gospoof:" + map[bool]string{true: "alert", false: "event"}[e.Kind == "alert"], "event": f}
		if x := s.opt["index"]; x != "" {
			m["index"] = x
		}
		body = m
		head["Authorization"] = "Splunk " + s.opt["token"]
		if !strings.Contains(to, "/services/collector") {
			to += "/services/collector/event"
		}
	case "elastic": // Elastic Common Schema
		kind := map[bool]string{true: "alert", false: "event"}[e.Kind == "alert"]
		body = map[string]any{"@timestamp": f["timestamp"], "message": headline(e), "ecs": map[string]string{"version": "8.11.0"},
			"event":  map[string]any{"kind": kind, "category": []string{"intrusion_detection"}, "type": []string{"info"}, "module": "gospoof", "severity": severity(e), "action": e.Kind},
			"source": map[string]any{"ip": e.IP}, "destination": map[string]any{"port": e.Port}, "observer": map[string]any{"product": "GoSpoof", "type": "honeypot", "hostname": f["sensor"]},
			"rule": map[string]any{"name": headline(event{Kind: e.Kind, Who: e.Who, IP: "any"})}, "gospoof": f}
		ix := s.opt["index"]
		if ix == "" {
			ix = "gospoof"
		}
		to += "/" + url.PathEscape(ix) + "/_doc"
		if k := s.opt["key"]; k != "" {
			head["Authorization"] = "ApiKey " + k
		}
	case "datadog":
		f["ddsource"], f["service"], f["hostname"] = "gospoof", "gospoof", f["sensor"]
		f["status"] = map[bool]string{true: "critical", false: "warning"}[severity(e) == 10]
		f["network"] = map[string]any{"client": map[string]any{"ip": e.IP}}
		body = []any{f}
		head["DD-API-KEY"] = s.opt["key"]
		to += "/api/v2/logs"
	case "loki":
		line, _ := json.Marshal(f)
		labels := map[string]string{"job": "gospoof", "kind": e.Kind}
		if e.Who != nil {
			labels["verdict"] = e.Who.Verdict
		}
		body = map[string]any{"streams": []any{map[string]any{"stream": labels, "values": [][]string{{strconv.FormatInt(e.Time.UnixNano(), 10), string(line)}}}}}
		if t := s.opt["tenant"]; t != "" {
			head["X-Scope-OrgID"] = t
		}
		to += "/loki/api/v1/push"
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	r, err := http.NewRequest(http.MethodPost, to, bytes.NewReader(b))
	if err != nil {
		return errors.New("bad address")
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "gospoof")
	for k, v := range head {
		r.Header.Set(k, v)
	}
	if u := s.opt["user"]; u != "" {
		r.SetBasicAuth(u, s.opt["pass"])
	}
	res, err := s.client.Do(r)
	if err != nil {
		var ue *url.Error // its text holds the address, which can be a secret
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	res.Body.Close()
	if res.StatusCode >= 300 {
		return refused{res.StatusCode}
	}
	s.skipped = 0
	return nil
}

func (s *sink) syslog(e event) error {
	u, _ := url.Parse(s.target)
	d := &net.Dialer{Timeout: 10 * time.Second}
	var c net.Conn
	var err error
	if u.Scheme == "tls" {
		cfg := s.tls.Clone()
		cfg.ServerName = u.Hostname()
		c, err = tls.DialWithDialer(d, "tcp", u.Host, cfg)
	} else {
		c, err = d.Dial(u.Scheme, u.Host)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = io.WriteString(c, syslogLine(e, s.opt["format"])+"\n")
	return err
}

// syslogLine writes RFC 3164 with a CEF, LEEF or JSON body. Input from
// attackers is escaped, so it cannot add fields or lines of its own.
func syslogLine(e event, format string) string {
	host, _ := os.Hostname()
	level := map[bool]int{true: 2, false: 4}[severity(e) == 10]
	pre := fmt.Sprintf("<%d>%s %s ", 16*8+level, e.Time.UTC().Format(time.Stamp), strings.ReplaceAll(host, " ", "-"))
	id := e.Kind
	if e.Who != nil {
		id = e.Who.Verdict
	}
	f := flat(e)
	detail := e.Detail
	if len(detail) > 900 { // many receivers cut UDP messages at 1 to 2 KB
		detail = strings.ToValidUTF8(detail[:900], "") + "..."
	}
	switch format {
	case "json":
		if detail != "" {
			f["detail"] = detail
		}
		b, _ := json.Marshal(f)
		return pre + "gospoof: " + string(b)
	case "leef":
		clean := strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace
		o := fmt.Sprintf("%sLEEF:1.0|GoSpoof|GoSpoof|3|%s|src=%s\tsev=%d\tcat=honeypot\tdevTime=%d", pre, id, e.IP, max(severity(e), 1), e.Time.UnixMilli())
		if e.Port > 0 {
			o += fmt.Sprintf("\tdstPort=%d", e.Port)
		}
		return o + "\tmsg=" + clean(headline(e)+". "+facts(event{Who: e.Who, Detail: detail}))
	}
	esc := strings.NewReplacer(`\`, `\\`, "=", `\=`, "\n", `\n`, "\r", "").Replace
	o := fmt.Sprintf("%sCEF:0|GoSpoof|GoSpoof|3|%s|%s|%d|src=%s rt=%d cat=honeypot", pre, id, headline(e), severity(e), e.IP, e.Time.UnixMilli())
	if e.Port > 0 {
		o += fmt.Sprintf(" dpt=%d", e.Port)
	}
	if e.Who != nil {
		o += fmt.Sprintf(" cs1Label=verdict cs1=%s cn1Label=score cn1=%d cs2Label=evidence cs2=%s", esc(e.Who.Verdict), e.Who.Score, esc(strings.Join(e.Who.Evidence, "; ")))
	}
	return o + " msg=" + esc(facts(event{Who: e.Who, Detail: detail}))
}

func sampleAlert() event {
	now := time.Now().UTC()
	return event{Time: now, Kind: "alert", IP: "192.0.2.1", Port: 22, Who: &visitor{IP: "192.0.2.1", Verdict: "artex-likely", Score: 60, First: now, Last: now,
		Evidence: []string{"TEST ALERT from goSpoof -test-alerts, not a real attack"}}}
}

// testSinks sends one marked sample everywhere and reports each result.
func testSinks(ss []*sink) error {
	var wg sync.WaitGroup
	res := make([]error, len(ss))
	for i, s := range ss {
		wg.Go(func() { res[i] = s.send(sampleAlert()) })
	}
	wg.Wait()
	bad := 0
	for i, s := range ss {
		if res[i] != nil {
			bad++
			fmt.Printf("FAILED  %-10s %v\n", s.kind, res[i])
		} else if strings.HasPrefix(s.target, "udp:") {
			fmt.Printf("sent    %-10s UDP gives no receipt, so check that it arrived\n", s.kind)
		} else {
			fmt.Printf("ok      %s\n", s.kind)
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d of %d destinations failed", bad, len(ss))
	}
	return nil
}
