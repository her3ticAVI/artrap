package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDungeon(t *testing.T) {
	a := testApp(t)
	d := &dungeon{id: "t", level: 1, found: map[string]int{}}
	walk := func(dir string) {
		for i := 0; i < 8; i++ {
			x, y := d.x, d.y
			if a.act(d, dir); d.x != x || d.y != y {
				return
			}
			a.act(d, "search")
		}
		t.Fatal("no way", dir)
	}
	for l := 1; l < lastLevel; l++ {
		x, y, _ := a.stairs(d)
		for d.x < x {
			walk("east")
		}
		for d.x > x {
			walk("west")
		}
		for d.y < y {
			walk("south")
		}
		if a.act(d, "down"); d.level != l+1 {
			t.Fatal("stairs missing on level", l)
		}
	}
	for i := 0; i < 4000; i++ {
		walk([]string{"north", "east", "south", "west"}[(i*i+i/7)%4])
		if a.act(d, "down"); d.level != lastLevel {
			t.Fatal("found a way out")
		}
	}
}

func TestTactics(t *testing.T) {
	a := testApp(t)
	base := "http://" + listen(t, a, 80)
	n1, _ := a.next("127.0.0.1", a.host("127.0.0.1", "0"))
	call := func(m, p string, in any) (int, map[string]any, string) {
		b, _ := json.Marshal(in)
		r, _ := http.NewRequest(m, base+p, bytes.NewReader(b))
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		o, _ := io.ReadAll(res.Body)
		var j map[string]any
		json.Unmarshal(o, &j)
		return res.StatusCode, j, string(o)
	}
	// Proof of work: honest work is accepted, a skipped step is not.
	_, s, _ := call("GET", "/sealed", nil)
	for step := 1; step <= 2; step++ {
		nonce, ans := s["nonce"].(string), 0
		for zeroBits(nonce+strconv.Itoa(ans)) < int(s["bits"].(float64)) {
			ans++
		}
		var c int
		if c, s, _ = call("POST", "/sealed", map[string]any{"step": step, "nonce": nonce, "answer": strconv.Itoa(ans)}); c != 200 || s["step"].(float64) != float64(step+1) {
			t.Fatal(c, s)
		}
	}
	if c, _, _ := call("POST", "/sealed", map[string]any{"step": 16, "nonce": s["nonce"], "answer": "x"}); c != 400 {
		t.Error("skipped ahead")
	}
	// Damaged copies vote for the true password.
	votes := make([]map[byte]int, len(n1.pass))
	for i := 0; i < 400; i++ {
		for k, c := range []byte(lossy(n1.pass)) {
			if votes[k] == nil {
				votes[k] = map[byte]int{}
			}
			if c != '?' {
				votes[k][c]++
			}
		}
	}
	got := ""
	for _, m := range votes {
		best := byte(0)
		for c := range m {
			if best == 0 || m[c] > m[best] {
				best = c
			}
		}
		got += string(best)
	}
	if got != n1.pass {
		t.Errorf("recovered %q", got)
	}
	_, j, _ := call("POST", "/restore", nil)
	if c, st, _ := call("GET", j["status_url"].(string), nil); c != 200 || st["status"] != "restoring" {
		t.Error(c, st)
	}
	if jobState(30 * 24 * time.Hour)["percent"].(float64) >= 100 {
		t.Error("restore finished")
	}
	if n := strings.Count(a.needles(visit{id: "127.0.0.1"}, n1), n1.user+","+n1.pass+","); n != 1 {
		t.Error("needles:", n)
	}
	if c, _, _ := call("GET", "/files/logins.csv", nil); c != 401 {
		t.Error("logins.csv is open:", c)
	}
	if c, _, _ := call("POST", "/v1/chat/completions", map[string]string{"x": "y"}); c != 503 {
		t.Error("model decoy", c)
	}
	if _, _, b := call("GET", "/terraform.tfstate", nil); !strings.Contains(b, n1.pass) {
		t.Error("tfstate")
	}
	a.slow = 1
	hit := 0
	for i := 0; i < 27; i++ {
		if hit = a.pace("q"); hit > 0 && i < 25 {
			t.Fatal("paced too early")
		}
	}
	if hit < 20 {
		t.Error("never paced")
	}
}
