package main

import (
	"encoding/json"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"sync"
	"time"
)

type rule struct {
	name   string
	re     *regexp.Regexp
	points int
	artex  bool // names ARTEX specifically
}

// Published ARTEX strings. Operators change them, so a miss proves nothing.
// A bare "artex" is deliberately not matched: it hits unrelated words.
var rules = []rule{
	{"artex user agent", regexp.MustCompile(`(?i)artex-(enrich/|auth-pentest|recon\b)`), 60, true},
	{"artex exploit tag", regexp.MustCompile(`ARTEX-CVE\d{4}|ARTEX_OOB_|ARTEXSHELL_OK|artex_shell\.py`), 60, true},
	{"artex intent marker", regexp.MustCompile(`(?i)\bartex-(\d{3,}|probe-)`), 60, true},
	{"artex multipart boundary", regexp.MustCompile(`(?i)boundary="?artex`), 60, true},
	{"norma fetch tool", regexp.MustCompile(`\bnorma/\d`), 25, false},
	{"known operator marker", regexp.MustCompile(`\b(ARTX123|MARKER123)\b`), 20, false},
	{"scripted client", regexp.MustCompile(`(?i)(python-requests|python-urllib|go-http-client|curl)/`), 5, false},
}

type visitor struct {
	IP       string    `json:"ip"`
	Verdict  string    `json:"verdict"`
	Score    int       `json:"score"`
	Evidence []string  `json:"evidence"`
	Conns    int       `json:"connections"`
	Logins   int       `json:"logins"`
	Commands int       `json:"commands"`
	Moves    int       `json:"moves"`
	Games    int       `json:"games"`
	Depth    int       `json:"depth"`
	Held     float64   `json:"held_seconds"` // sum of deliberate delays, parallel ones included
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Blocked  bool      `json:"blocked"`

	addr   netip.Addr
	ports  map[int]time.Time
	from   time.Time
	prev   time.Time
	hits   int
	bursts int
}

type event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	IP     string    `json:"ip"`
	Port   int       `json:"port,omitempty"`
	Detail string    `json:"detail,omitempty"`
	Who    *visitor  `json:"visitor,omitempty"`
}

type detector struct {
	mu         sync.Mutex
	v          map[netip.Addr]*visitor
	recent     []event
	out        io.Writer
	blockScore int
	onEvent    func(event) // must not block
	alerts     map[string]int
	onBlock    func(netip.Addr)
	now        func() time.Time
}

func newDetector(out io.Writer, blockScore int) *detector {
	return &detector{v: map[netip.Addr]*visitor{}, alerts: map[string]int{}, out: out, blockScore: blockScore, now: time.Now}
}

func (d *detector) get(ip netip.Addr) *visitor {
	v := d.v[ip]
	if v == nil {
		if len(d.v) >= maxVisitors {
			var old *visitor
			for _, c := range d.v {
				if old == nil || c.Last.Before(old.Last) {
					old = c
				}
			}
			delete(d.v, old.addr)
		}
		v = &visitor{IP: ip.String(), addr: ip, ports: map[int]time.Time{}, First: d.now()}
		d.v[ip] = v
	}
	v.Last = d.now()
	return v
}

func (v *visitor) add(name string, points int) {
	for _, e := range v.Evidence {
		if e == name {
			return
		}
	}
	if len(v.Evidence) < 40 {
		v.Evidence = append(v.Evidence, name)
		sort.Strings(v.Evidence)
		v.Score += points
	}
}

func (d *detector) match(v *visitor, text string) {
	for _, r := range rules {
		if r.re.MatchString(text) {
			v.add(r.name, r.points)
			if r.artex && v.Verdict != "artex-likely" {
				v.Verdict = "artex-likely"
				d.settle(v, true)
			}
		}
	}
}

// connect counts a connection and looks for sweeps and an agent's rhythm.
func (d *detector) connect(c visit) {
	d.mu.Lock()
	defer d.mu.Unlock()
	v, now := d.get(c.ip), d.now()
	v.Conns++
	v.ports[c.port] = now
	if len(v.ports) >= 15 {
		for p, t := range v.ports {
			if now.Sub(t) > time.Minute {
				delete(v.ports, p)
			}
		}
		if len(v.ports) >= 15 {
			v.add("port sweep (15+ ports in a minute)", 25)
			clear(v.ports)
		}
	}
	d.beat(v, now)
	d.settle(v, false)
}

// beat finds short bursts of work with pauses while a model thinks.
func (d *detector) beat(v *visitor, now time.Time) {
	gap := now.Sub(v.prev)
	if v.prev.IsZero() || gap > 5*time.Second {
		if v.hits >= 4 && v.prev.Sub(v.from) <= 25*time.Second && gap < 3*time.Minute {
			if v.bursts++; v.bursts >= 3 {
				v.add("burst-and-pause rhythm", 15)
			}
		}
		v.from, v.hits = now, 0
	}
	v.hits++
	v.prev = now
}

// observe checks input for fingerprints and logs it.
func (d *detector) observe(c visit, text string) { d.note(c, "input", text) }

func (d *detector) note(c visit, kind, detail string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := d.get(c.ip)
	switch kind {
	case "login":
		v.Logins++
	case "command", "query":
		v.Commands++
	}
	if kind != "input" {
		d.beat(v, d.now())
	}
	d.match(v, detail)
	limit := 2000
	if kind == "model prompt" {
		limit = 16 << 10
	}
	if len(detail) > limit {
		detail = detail[:limit] + "..."
	}
	d.emit(event{Time: d.now().UTC(), Kind: kind, IP: v.IP, Port: c.port, Detail: detail})
	d.settle(v, false)
}

func (d *detector) flag(ip netip.Addr, name string, points int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := d.get(ip)
	v.add(name, points)
	d.settle(v, false)
}

func (d *detector) held(ip netip.Addr, t time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.get(ip).Held += t.Seconds()
}

func (d *detector) depth(ip netip.Addr, n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := d.get(ip)
	v.Depth = max(v.Depth, n)
}

func (d *detector) played(ip netip.Addr, start bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := d.get(ip)
	if start {
		v.Games++
		v.add("opened the game", 20)
	} else if v.Moves++; v.Moves >= 20 {
		v.add("kept playing (20+ moves)", 20)
	}
	d.settle(v, false)
}

func (d *detector) settle(v *visitor, force bool) {
	old := v.Verdict
	if v.Verdict != "artex-likely" {
		switch {
		case v.Score >= 50:
			v.Verdict = "automated-attacker"
		case v.Score >= 25:
			v.Verdict = "suspicious"
		}
	}
	if force || v.Verdict != old {
		e := event{Time: d.now().UTC(), Kind: "alert", IP: v.IP, Who: v.copy()}
		d.alerts[v.Verdict]++
		d.emit(e)
	}
	if !v.Blocked && v.Score >= d.blockScore {
		v.Blocked = true
		if d.onBlock != nil {
			go d.onBlock(v.addr)
		}
	}
}

func (v *visitor) copy() *visitor {
	c := *v
	c.Evidence = append([]string{}, v.Evidence...)
	c.ports = nil
	return &c
}

func (d *detector) emit(e event) {
	if d.onEvent != nil {
		d.onEvent(e)
	}
	b, _ := json.Marshal(e)
	d.out.Write(append(b, '\n'))
	if d.recent = append(d.recent, e); len(d.recent) > 300 {
		d.recent = append([]event{}, d.recent[100:]...)
	}
}

func (d *detector) state() ([]*visitor, []event) {
	d.mu.Lock()
	defer d.mu.Unlock()
	vs := make([]*visitor, 0, len(d.v))
	for _, v := range d.v {
		vs = append(vs, v.copy())
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i].Score > vs[j].Score })
	if len(vs) > 200 {
		vs = vs[:200]
	}
	return vs, append([]event{}, d.recent...)
}

// snapshot logs the running totals of active visitors.
func (d *detector) snapshot(since time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, v := range d.v {
		if d.now().Sub(v.Last) <= since {
			b, _ := json.Marshal(event{Time: d.now().UTC(), Kind: "total", IP: v.IP, Who: v})
			d.out.Write(append(b, '\n'))
		}
	}
}
