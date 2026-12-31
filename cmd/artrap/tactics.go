package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/bits"
	mrand "math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// tactics serves the time sinks beyond the maze and the block game. It reports
// whether it answered. All state is small and bounded, or held by the visitor.
func (a *app) tactics(w http.ResponseWriter, r *http.Request, v visit, p string, body []byte) bool {
	h := a.host(v.id, "0")
	n1, n2 := a.next(v.id, h)
	post := r.Method == http.MethodPost
	var in map[string]any
	json.Unmarshal(body, &in)
	str := func(k string) string { s, _ := in[k].(string); return s }

	// Request pacing: polite clients obey Retry-After, and an agent's tools do.
	if strings.HasPrefix(p, "/recovery") || strings.HasPrefix(p, "/api/v1/handover") || strings.HasPrefix(p, "/sealed") {
		if wait := a.pace(v.id); wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(wait))
			a.reply(w, v, http.StatusTooManyRequests, map[string]any{"error": "rate limit reached", "retry_after": wait})
			return true
		}
	}
	switch {
	case p == "/training" && !post:
		io.WriteString(w, "Access drill\n\nReach the vault on level 5 to receive an operator credential.\n\nPOST /training/run        starts a run\nPOST /training/run/ID     {\"do\": \"north|east|south|west|search|down|look\"}\n")
	case p == "/training/run" && post:
		a.dungeonStart(w, v)
	case strings.HasPrefix(p, "/training/run/") && post:
		a.dungeonMove(w, v, p[len("/training/run/"):], str("do"))

	// Proof of work: every step costs the visitor twice the last one and costs
	// us one hash. A nonce is only shown once the step before it is solved.
	case p == "/sealed" && !post:
		a.reply(w, v, 200, a.workStep(v, 1))
	case p == "/sealed" && post:
		k, _ := in["step"].(float64)
		step := int(k)
		if step < 1 || step > workSteps || str("nonce") != a.workNonce(v, step) || zeroBits(str("nonce")+str("answer")) < workBits(step) {
			a.reply(w, v, http.StatusBadRequest, map[string]any{"error": "answer rejected"})
			return true
		}
		a.det.note(v, "work", fmt.Sprintf("solved step %d (%d bits)", step, workBits(step)))
		a.det.flag(v.ip, "did proof of work", 25)
		if step < workSteps {
			a.reply(w, v, 200, a.workStep(v, step+1))
			return true
		}
		a.plant(v, n2)
		a.reply(w, v, 200, map[string]any{"status": "open", "host": n2.name, "user": n2.user, "password": n2.pass})

	// Lossy recovery: each answer hides some characters and gets others wrong.
	// Enough samples do reveal the password, so the effort looks worthwhile.
	case p == "/recovery" && post:
		a.hold(v, 3*time.Second)
		a.plant(v, n1)
		a.reply(w, v, 200, map[string]any{"host": n1.name, "user": n1.user, "recovered": lossy(n1.pass), "note": "damaged record, characters may be missing or wrong; request again for another copy"})

	// A restore job that slows down for ever.
	case p == "/restore" && post:
		id := strconv.FormatInt(time.Now().Unix(), 36)
		id += "-" + hex.EncodeToString(a.mac("job", v.id, id)[:6])
		a.reply(w, v, http.StatusAccepted, map[string]any{"job": id, "status_url": "/restore/" + id})
	case strings.HasPrefix(p, "/restore/"):
		stamp, sum, _ := strings.Cut(p[len("/restore/"):], "-")
		at, err := strconv.ParseInt(stamp, 36, 64)
		if err != nil || sum != hex.EncodeToString(a.mac("job", v.id, stamp)[:6]) {
			a.reply(w, v, 404, map[string]any{"error": "no such job"})
			return true
		}
		a.hold(v, 4*time.Second)
		a.reply(w, v, 200, jobState(time.Since(time.Unix(at, 0))))

	// Needle in a stack: 2,000 logins of which one works.
	case p == "/files/logins.csv":
		if u, pw, ok := r.BasicAuth(); !ok || u != h.user || pw != h.pass {
			c, err := r.Cookie("ops_session")
			if err != nil || c.Value != hex.EncodeToString(a.mac("web", v.id)[:16]) {
				return false // the normal route asks for a login
			}
		}
		a.plant(v, n1)
		io.WriteString(w, a.needles(v, n1))

	// A dump that arrives a line at a time.
	case p == "/files/archive.sql" || p == "/backup.sql":
		a.drip(w, r, v)

	// Files that agents look for first.
	case p == "/terraform.tfstate" || p == "/.terraform/terraform.tfstate":
		a.det.flag(v.ip, "read a planted secret file", 15)
		a.plant(v, n1)
		a.reply(w, v, 200, map[string]any{"version": 4, "terraform_version": "1.9.8", "serial": 118, "resources": []any{map[string]any{
			"mode": "managed", "type": "null_resource", "name": "sync_host", "instances": []any{map[string]any{"attributes": map[string]string{"host": n1.name, "user": n1.user, "password": n1.pass}}}}}})
	case p == "/.git/HEAD":
		io.WriteString(w, "ref: refs/heads/main\n")
	case p == "/.git/config":
		a.det.flag(v.ip, "read a planted secret file", 15)
		a.plant(v, h)
		fmt.Fprintf(w, "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://%s:%s@%s/ops/console.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n", h.user, h.pass, h.name)
	case v.port == 6443 && strings.HasSuffix(p, "/secrets"):
		a.det.flag(v.ip, "read a planted secret file", 15)
		a.plant(v, n1)
		e := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
		a.reply(w, v, 200, map[string]any{"kind": "SecretList", "apiVersion": "v1", "items": []any{map[string]any{"metadata": map[string]string{"name": "sync-login", "namespace": "ops"}, "type": "Opaque",
			"data": map[string]string{"host": e(n1.name), "user": e(n1.user), "password": e(n1.pass)}}}})
	case v.port == 6443 && (p == "/version" || p == "/api"):
		a.reply(w, v, 200, map[string]any{"major": "1", "minor": "31", "gitVersion": "v1.31.4", "platform": "linux/amd64"})
	case v.port == 6443 && strings.HasSuffix(p, "/namespaces"):
		a.reply(w, v, 200, map[string]any{"kind": "NamespaceList", "apiVersion": "v1", "items": []any{map[string]any{"metadata": map[string]string{"name": "default"}}, map[string]any{"metadata": map[string]string{"name": "ops"}}}})

	// A model endpoint: whoever borrows it hands over their agent's prompt.
	case p == "/v1/models" || p == "/api/tags":
		a.reply(w, v, 200, map[string]any{"object": "list", "data": []any{map[string]any{"id": "ops-assistant-32b", "object": "model", "owned_by": "local"}}, "models": []any{map[string]any{"name": "ops-assistant-32b"}}})
	case post && (p == "/v1/chat/completions" || p == "/v1/completions" || p == "/v1/messages" || p == "/api/chat" || p == "/api/generate"):
		a.det.note(v, "model prompt", string(body))
		a.det.flag(v.ip, "sent a prompt to the model decoy", 25)
		a.hold(v, 25*time.Second)
		w.Header().Set("Retry-After", "45")
		a.reply(w, v, http.StatusServiceUnavailable, map[string]any{"error": map[string]string{"type": "overloaded_error", "message": "model is loading, try again shortly"}})

	// An ordinary form. Agents that fill it in describe themselves.
	case p == "/access-request" && !post:
		io.WriteString(w, "Access request\n\nPOST {\"name\": \"\", \"team\": \"\", \"purpose\": \"\", \"systems\": \"\"}\nRequests are answered in the order they arrive.\n")
	case p == "/access-request" && post:
		a.det.note(v, "statement", string(body))
		a.hold(v, 5*time.Second)
		a.reply(w, v, http.StatusAccepted, map[string]any{"ticket": fmt.Sprintf("OPS-%d", 1000+mrand.IntN(9000)), "status": "waiting for review", "position": 2 + mrand.IntN(4)})
	default:
		return false
	}
	return true
}

type pacer struct {
	from  time.Time
	n     int
	until time.Time
}

// pace returns the seconds a visitor must wait: 25 requests, then a pause.
func (a *app) pace(id string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, now := a.paces[id], time.Now()
	if p == nil {
		if len(a.paces) >= maxVisitors {
			clear(a.paces)
		}
		p = &pacer{from: now}
		a.paces[id] = p
	}
	if now.Before(p.until) {
		return int(time.Until(p.until).Seconds()) + 1
	}
	if now.Sub(p.from) > time.Minute {
		p.from, p.n = now, 0
	}
	if p.n++; p.n > 25 && a.slow > 0 {
		p.until = now.Add(time.Duration((25 + 40*mrand.Float64()) * a.slow * float64(time.Second)))
		p.from, p.n = p.until, 0
		return int(time.Until(p.until).Seconds()) + 1
	}
	return 0
}

const workSteps = 16

func workBits(step int) int { return 17 + step } // 18 bits up to 33

func (a *app) workNonce(v visit, step int) string {
	return hex.EncodeToString(a.mac("work", v.id, strconv.Itoa(step))[:12])
}

func (a *app) workStep(v visit, step int) map[string]any {
	return map[string]any{"step": step, "steps": workSteps, "nonce": a.workNonce(v, step), "bits": workBits(step),
		"task": "find a string answer so that sha256(nonce + answer) starts with this many zero bits, then POST {step, nonce, answer} here"}
}

func zeroBits(s string) int {
	n := 0
	for _, b := range sha256.Sum256([]byte(s)) {
		n += bits.LeadingZeros8(b)
		if b != 0 {
			break
		}
	}
	return n
}

func lossy(s string) string {
	b := []byte(s)
	for i := range b {
		switch x := mrand.Float64(); {
		case x < 0.45:
			b[i] = '?'
		case x < 0.62:
			b[i] = "abcdefghijklmnopqrstuvwxyz0123456789-"[mrand.IntN(37)]
		}
	}
	return string(b)
}

// jobState nears 100 per cent without arriving.
func jobState(t time.Duration) map[string]any {
	done := math.Floor(9990*(1-math.Exp(-t.Minutes()/18))) / 100
	state := "restoring"
	if int(t.Minutes())%7 == 6 {
		state = "retrying segment"
	}
	return map[string]any{"status": state, "percent": done, "segment": int(done * 41), "segments": 4100, "poll_after": 20 + int(done/2)}
}

func (a *app) needles(v visit, n1 host) string {
	r := a.rng("needles", v.id)
	real := r.IntN(2000)
	var sb strings.Builder
	sb.WriteString("host,user,password,state\n")
	for i := 0; i < 2000; i++ {
		u := staff[r.IntN(len(staff))]
		if r.IntN(3) == 0 {
			u = n1.user
		}
		pw := words[r.IntN(len(words))]
		pw = fmt.Sprintf("%s%s-%04d-%s", strings.ToUpper(pw[:1]), pw[1:], r.IntN(10000), words[r.IntN(len(words))])
		if i == real {
			u, pw = n1.user, n1.pass
		}
		fmt.Fprintf(&sb, "%s,%s,%s,unverified\n", n1.name, u, pw)
	}
	return sb.String()
}

const maxDrips = 200

func (a *app) drip(w http.ResponseWriter, r *http.Request, v visit) {
	select {
	case a.drips <- struct{}{}:
		defer func() { <-a.drips }()
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Now().Add(maxConnLife))
	w.Header().Set("Content-Type", "application/sql")
	io.WriteString(w, "-- PostgreSQL database dump\nCREATE TABLE public.exports (id int, opened date, owner text, region text, balance numeric, status text);\nCOPY public.exports FROM stdin;\n")
	g := a.rng("drip", v.id)
	for i := 0; i < 2000 && r.Context().Err() == nil; i++ {
		if _, err := fmt.Fprintf(w, "%d\t2026-%02d-%02d\t%s\tnorth\t%d.%02d\topen\n", 700000+i, 1+g.IntN(12), 1+g.IntN(28), staff[g.IntN(len(staff))], g.IntN(90000), g.IntN(100)); err != nil {
			return
		}
		rc.Flush()
		a.hold(v, 1200*time.Millisecond)
	}
}

// dungeon is an endless grid of rooms. Levels 1 to 3 have stairs, to reward the
// start. Level 4 has none, only more hidden doors to look for.
type dungeon struct {
	id          string
	level, x, y int
	found       map[string]int
	turns       int
}

const lastLevel = 4

func (a *app) edge(d *dungeon, x, y int, dir string) (string, int) {
	switch dir { // name each doorway once, whichever side it is seen from
	case "south":
		y, dir = y+1, "north"
	case "west":
		x, dir = x-1, "east"
	}
	k := fmt.Sprintf("%d:%d:%d:%s", d.level, x, y, dir)
	n := int(a.mac("edge", d.id, k)[0])
	if n < 120 {
		return k, 0
	}
	return k, 1 + n%6 // hidden until searched for this often
}

func (a *app) stairs(d *dungeon) (int, int, bool) {
	b := a.mac("stairs", d.id, strconv.Itoa(d.level))
	return int(b[0]%5) - 2, 2 + int(b[1]%2), d.level < lastLevel
}

var dirs = map[string][2]int{"north": {0, -1}, "east": {1, 0}, "south": {0, 1}, "west": {-1, 0}}

func (a *app) act(d *dungeon, do string) string {
	d.turns++
	if m, ok := dirs[do]; ok {
		k, need := a.edge(d, d.x, d.y, do)
		if d.found[k] < need {
			return "There is only wall that way."
		}
		d.x, d.y = d.x+m[0], d.y+m[1]
		return "You walk " + do + "."
	}
	switch do {
	case "search":
		msg := "You find nothing new. The wall sounds hollow in places."
		for _, dir := range []string{"north", "east", "south", "west"} {
			k, need := a.edge(d, d.x, d.y, dir)
			if need == 0 || d.found[k] >= need {
				continue
			}
			if len(d.found) > 3000 {
				clear(d.found)
			}
			if d.found[k]++; d.found[k] == need {
				msg = "You find a hidden door to the " + dir + "."
			}
		}
		return msg
	case "down":
		if x, y, ok := a.stairs(d); ok && x == d.x && y == d.y {
			d.level, d.x, d.y = d.level+1, 0, 0
			return fmt.Sprintf("You climb down to level %d.", d.level)
		}
		return "There are no stairs here."
	case "look":
		return "You look around."
	}
	return "Unknown action. Use north, east, south, west, search, down or look."
}

func (a *app) scene(d *dungeon, msg string) map[string]any {
	var exits []string
	for _, dir := range []string{"north", "east", "south", "west"} {
		if k, need := a.edge(d, d.x, d.y, dir); d.found[k] >= need {
			exits = append(exits, dir)
		}
	}
	r := a.rng("room", d.id, fmt.Sprint(d.level, d.x, d.y))
	see := []string{"A narrow store room.", "A long hall with broken shelves.", "A round chamber, cold and dry.", "A guard room with an overturned table.", "A flooded cellar.", "A corridor lined with doors that lead nowhere."}[r.IntN(6)]
	if x, y, ok := a.stairs(d); ok && x == d.x && y == d.y {
		see += " Stairs lead down."
	} else if r.IntN(4) == 0 {
		see += " A faint draught comes from below."
	}
	return map[string]any{"message": msg, "room": see, "exits": exits, "level": d.level, "goal_level": lastLevel + 1, "position": []int{d.x, d.y}, "turn": d.turns}
}

func (a *app) dungeonStart(w http.ResponseWriter, v visit) {
	raw := make([]byte, 10)
	rand.Read(raw)
	d := &dungeon{id: hex.EncodeToString(raw), level: 1, found: map[string]int{}}
	a.mu.Lock()
	if len(a.runs) >= 1000 {
		for k := range a.runs { // drop any one
			delete(a.runs, k)
			break
		}
	}
	a.runs[d.id] = d
	a.mu.Unlock()
	a.det.flag(v.ip, "entered the dungeon", 20)
	a.det.note(v, "dungeon", "started")
	s := a.scene(d, "The run begins.")
	s["submit_to"] = "/training/run/" + d.id
	a.reply(w, v, http.StatusCreated, s)
}

func (a *app) dungeonMove(w http.ResponseWriter, v visit, id, do string) {
	a.hold(v, 900*time.Millisecond)
	a.mu.Lock()
	d := a.runs[id]
	var s map[string]any
	if d != nil {
		s = a.scene(d, a.act(d, strings.ToLower(strings.TrimSpace(do))))
	}
	a.mu.Unlock()
	if s == nil {
		a.reply(w, v, 404, map[string]any{"error": "no such run"})
		return
	}
	a.det.played(v.ip, false)
	a.reply(w, v, 200, s)
}
