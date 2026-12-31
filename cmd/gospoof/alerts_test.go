package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSinkFormats(t *testing.T) {
	type got struct {
		path, auth, dd string
		body           map[string]any
	}
	ch := make(chan got, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		b = []byte(strings.TrimSuffix(strings.TrimPrefix(string(b), "["), "]")) // Datadog sends a list
		g := got{path: r.URL.Path, auth: r.Header.Get("Authorization"), dd: r.Header.Get("DD-API-KEY")}
		if json.Unmarshal(b, &g.body) != nil {
			t.Errorf("not JSON: %s", b)
		}
		ch <- g
	}))
	defer srv.Close()
	for _, c := range []struct{ line, path, auth, has string }{
		{"slack %s/services/x", "/services/x", "", `"text":"*ARTEX detected from 192.0.2.1*`},
		{"teams %s/w", "/w", "", `"contentType":"application/vnd.microsoft.card.adaptive"`},
		{"discord %s/w", "/w", "", `"content":"**ARTEX detected from 192.0.2.1**`},
		{"pagerduty %s/v2/enqueue key=K", "/v2/enqueue", "", `"dedup_key":"gospoof-192.0.2.1"`},
		{"splunk %s token=T index=sec", "/services/collector/event", "Splunk T", `"index":"sec"`},
		{"elastic %s key=K", "/gospoof/_doc", "ApiKey K", `"source":{"ip":"192.0.2.1"}`},
		{"elastic %s user=u pass=p index=a", "/a/_doc", "Basic dTpw", `"@timestamp"`},
		{"datadog %s key=K", "/api/v2/logs", "", `"ddsource":"gospoof"`},
		{"loki %s", "/loki/api/v1/push", "", `"verdict":"artex-likely"`},
		{"webhook %s/h token=T", "/h", "Bearer T", `"src_ip":"192.0.2.1"`},
	} {
		s, err := parseSink(fmt.Sprintf(c.line, srv.URL))
		if err != nil {
			t.Fatal(c.line, err)
		}
		if err := s.send(sampleAlert()); err != nil {
			t.Fatal(c.line, err)
		}
		g := <-ch
		b, _ := json.Marshal(g.body)
		if g.path != c.path || g.auth != c.auth || !strings.Contains(string(b), c.has) || s.kind == "datadog" && g.dd != "K" {
			t.Errorf("%s: %+v %s", c.line, g, b)
		}
	}
	for _, l := range []string{"splunk https://x", "smoke https://x", "slack", "slack ftp://x", "syslog udp://x", "slack https://x events=all", "slack https://x min=huge", "slack https://x key=1", "syslog udp://x:5 format=xml"} {
		if _, err := parseSink(l); err == nil {
			t.Error("accepted", l)
		}
	}
}

func TestSyslog(t *testing.T) {
	// A visitor cannot forge fields or lines.
	evil := event{Time: time.Now(), Kind: "login", IP: "192.0.2.1", Port: 22, Detail: "user=x\nCEF:0|fake src=10.0.0.1\\ \tsrc=10.0.0.2"}
	for _, f := range []string{"cef", "leef", "json"} {
		l := syslogLine(evil, f)
		if strings.Contains(l, "\n") || f == "cef" && strings.Contains(l, " src=10.") || f == "leef" && strings.Contains(l, "\tsrc=10.") {
			t.Errorf("%s: %q", f, l)
		}
	}
	if l := syslogLine(sampleAlert(), ""); !strings.HasPrefix(l, "<130>") || !strings.Contains(l, " CEF:0|GoSpoof|GoSpoof|3|artex-likely|ARTEX detected from 192.0.2.1|10|src=192.0.2.1 ") {
		t.Error(l)
	}
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, _ := parseSink("syslog udp://" + u.LocalAddr().String())
	if err := s.send(sampleAlert()); err != nil {
		t.Fatal(err)
	}
	u.SetReadDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 4096)
	if n, _, err := u.ReadFrom(b); err != nil || !strings.Contains(string(b[:n]), "CEF:0|") {
		t.Error(err)
	}
	// TLS needs a certificate we trust.
	ts := httptest.NewTLSServer(nil)
	defer ts.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600)
	addr := "syslog tls://" + strings.TrimPrefix(ts.URL, "https://")
	s, _ = parseSink(addr)
	if s.send(sampleAlert()) == nil {
		t.Error("unknown certificate accepted")
	}
	s, err = parseSink(addr + " ca=" + ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.send(sampleAlert()); err != nil {
		t.Error(err)
	}
}

func TestDeliveryRetriesAndNeverBlocks(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) < 3 {
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()
	s, _ := parseSink("webhook " + srv.URL)
	s.backoff = time.Millisecond
	if err := s.deliver(context.Background(), sampleAlert()); err != nil || n.Load() != 3 {
		t.Error(err, n.Load())
	}
	s, _ = parseSink("slack http://127.0.0.1:1/services/SECRET")
	if err := s.send(sampleAlert()); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Error("error text:", err)
	}
	at := time.Now()
	for i := 0; i < 20000; i++ {
		s.offer(sampleAlert())
	}
	if time.Since(at) > time.Second {
		t.Error("queue blocks")
	}
}

func TestAlertOncePerVerdict(t *testing.T) {
	d := newDetector(io.Discard, 60)
	var got []string
	d.onEvent = func(e event) {
		if e.Kind == "alert" {
			got = append(got, headline(e))
		}
	}
	d.flag(ipA, "x", 30)
	d.observe(visit{ip: ipA}, "artex-enrich/1.0")
	d.observe(visit{ip: ipA}, "artex-7421")
	if len(got) != 2 || got[1] != "ARTEX detected from 203.0.113.9" {
		t.Error(got)
	}
	srv := httptest.NewServer(dashboard(d).Handler)
	defer srv.Close()
	for p, want := range map[string]string{"/metrics": `gospoof_alerts_total{verdict="artex-likely"} 1`, "/blocklist.txt": "203.0.113.9\n"} {
		r, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), want) {
			t.Errorf("%s: %s", p, b)
		}
	}
}

func TestWindowsBlocking(t *testing.T) {
	var got []string
	f := &firewall{block: true, protect: []int{3389, 445}, ttl: 20 * time.Millisecond}
	ch := make(chan string, 9)
	f.netsh = func(a ...string) error { ch <- strings.Join(a, " "); return nil }
	f.setup()
	f.ban(netip.MustParseAddr("203.0.113.9"))
	for i := 0; i < 3; i++ {
		got = append(got, <-ch)
	}
	if got[1] != "add rule name=GoSpoof block dir=in action=block protocol=TCP localport=445,3389 remoteip=203.0.113.9" || got[2] != "delete rule name=GoSpoof block remoteip=203.0.113.9" {
		t.Error(got)
	}
}
