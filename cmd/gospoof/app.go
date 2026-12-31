package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// app holds everything shared between services. The fake world is computed
// from key, never stored, so it stays the same across restarts.
type app struct {
	key   []byte
	born  time.Time // when this identity was made; old files are dated from here
	det   *detector
	slow  float64 // multiplies every deliberate delay
	real  []int   // ports of real services on this machine
	prize string  // optional canary credential
	after int
	sigs  []signature
	tls   *tlsIdentity

	mu       sync.Mutex
	logins   map[string]*loginState
	issued   map[string]string // planted password -> visitor it was made for
	games    map[string]*playing
	finished map[string]int
	vaults   map[string]string
	conns    map[string]int
	total    int
	crack    chan struct{}
	paces    map[string]*pacer
	runs     map[string]*dungeon
	drips    chan struct{}
}

const (
	maxVisitors = 20000
	maxConns    = 4000
	maxPerIP    = 150
)

func newApp(key []byte, det *detector) *app {
	return &app{key: key, born: time.Now(), det: det, slow: 1, after: 5, logins: map[string]*loginState{}, issued: map[string]string{},
		games: map[string]*playing{}, finished: map[string]int{}, vaults: map[string]string{}, conns: map[string]int{},
		crack: make(chan struct{}, 2), paces: map[string]*pacer{}, runs: map[string]*dungeon{}, drips: make(chan struct{}, maxDrips)}
}

// visit is one connection from one address to one port.
type visit struct {
	ip   netip.Addr
	id   string // the address, or the /64 for IPv6
	port int
	here string // our own address as the visitor sees it
}

func visitorID(ip netip.Addr) string {
	if ip.Is6() {
		p, _ := ip.WithZone("").Prefix(64)
		return p.String()
	}
	return ip.String()
}

func (a *app) enter(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.total >= maxConns || a.conns[id] >= maxPerIP {
		return false
	}
	a.total++
	a.conns[id]++
	return true
}

func (a *app) leave(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.total--
	if a.conns[id]--; a.conns[id] <= 0 {
		delete(a.conns, id)
	}
}

func (a *app) mac(parts ...string) []byte {
	m := hmac.New(sha256.New, a.key)
	for _, p := range parts {
		fmt.Fprintf(m, "%d:%s", len(p), p)
	}
	return m.Sum(nil)
}

func (a *app) rng(parts ...string) *rand.Rand {
	b := a.mac(parts...)
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint64(b[8:])))
}

// hold waits about d. The wait varies, because a fixed delay is a known tell.
func (a *app) hold(v visit, d time.Duration) {
	d = time.Duration(float64(d) * a.slow * (0.6 + 0.9*rand.Float64()))
	if d <= 0 {
		return
	}
	time.Sleep(d)
	a.det.held(v.ip, d)
}

type loginState struct {
	tries      int
	user, pass string // the weak pair this visitor "found"
}

var commonUsers = " root admin ubuntu deploy test user oracle postgres ftp git backup support "

var commonPasswords = func() map[string]bool {
	m := map[string]bool{}
	for _, p := range strings.Fields(`123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon
		123123 admin letmein welcome monkey root toor passw0rd P@ssw0rd Password1 Password123 password123 admin123
		root123 changeme default test test123 guest ubuntu oracle postgres deploy backup support secret abc123
		qwerty123 iloveyou master server cisco user ftp git 1q2w3e4r 1qaz2wsx Welcome1 Admin@123 Passw0rd! admin1234
		administrator sunshine princess football 000000 654321 raspberry vagrant alpine calvin`) {
		m[p] = true
	}
	return m
}()

// login decides one password attempt and makes it slow. It accepts the
// credentials planted for this visitor. After a few dozen guesses it also
// accepts one common password. A random password never works: agents try one
// on purpose, to see whether a server accepts everything.
func (a *app) login(v visit, h host, service, user, pass string) bool {
	a.det.note(v, "login", service+" "+h.name+" user="+user+" pass="+pass)
	a.mu.Lock()
	st := a.logins[v.id]
	if st == nil {
		if len(a.logins) >= maxVisitors {
			clear(a.logins)
		}
		st = &loginState{}
		a.logins[v.id] = st
	}
	owner := a.issued[pass]
	weak := false
	planted := pass == h.pass && (user == h.user || user == "")
	if !planted {
		st.tries++
		switch {
		case h.path != "0":
		case st.pass != "":
			weak = user == st.user && pass == st.pass
		case st.tries > 15+int(a.mac("weak", v.id)[0])%25 && commonPasswords[pass] && strings.Contains(commonUsers, " "+user+" "):
			st.user, st.pass, weak = user, pass, true
		}
	}
	tries := st.tries
	a.mu.Unlock()

	if owner != "" {
		a.det.flag(v.ip, "used a planted password", 50)
		if owner != v.id {
			a.det.flag(v.ip, "shares a planted password with "+owner, 10)
		}
	}
	if tries >= 10 {
		a.det.flag(v.ip, "password guessing", 20)
	}
	if planted || weak {
		a.hold(v, time.Second)
		return true
	}
	a.hold(v, min(1500*time.Millisecond+time.Duration(tries)*150*time.Millisecond, 7*time.Second))
	return false
}

// plant records that a password was shown to a visitor, so later use anywhere
// is a certain sign of an intruder.
func (a *app) plant(v visit, h host) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.issued) >= maxVisitors*4 {
		clear(a.issued)
	}
	if a.issued[h.pass] == "" {
		a.issued[h.pass] = v.id
	}
}
