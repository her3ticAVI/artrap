package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var ipA = netip.MustParseAddr("203.0.113.9")

func testApp(t *testing.T) *app {
	t.Helper()
	a, err := loadApp("", newDetector(io.Discard, 60))
	if err != nil {
		t.Fatal(err)
	}
	a.slow = 0
	return a
}

// listen serves the decoy for one port on a random local port.
func listen(t *testing.T, a *app, port int) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := newFeed()
	s := a.webServer()
	go s.Serve(f)
	t.Cleanup(func() { l.Close(); s.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go a.serve(c, port, f)
		}
	}()
	return l.Addr().String()
}

func TestEveryPortHasAStableBanner(t *testing.T) {
	a := testApp(t)
	if len(a.sigs) < 1000 {
		t.Fatal("too few signatures:", len(a.sigs))
	}
	if n := len(parseSignatures(strings.ReplaceAll(builtinSignatures, "\n", "\r\n"), false)); n != len(a.sigs) {
		t.Fatal("Windows line endings lose signatures:", n)
	}
	kinds := map[string]bool{}
	for p := 1; p <= 65535; p++ {
		b := a.banner(p)
		if len(b) < 4 {
			t.Fatalf("port %d: %q", p, b)
		}
		if p%997 == 0 && b != a.banner(p) {
			t.Fatal("banner changed on port", p)
		}
		kinds[b] = true
	}
	t.Log("signatures:", len(a.sigs), "distinct banners:", len(kinds))
	for _, p := range []int{21, 23, 25, 110, 143, 3306, 31337, 60001} {
		c, err := net.Dial("tcp", listen(t, a, p))
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64)
		if n, err := c.Read(buf); n == 0 {
			t.Errorf("port %d gave no banner: %v", p, err)
		}
		c.Close()
	}
}

func dial(a *app, addr, user, pass string) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(pass)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
}

func TestLoginRules(t *testing.T) {
	a := testApp(t)
	v := visit{ip: ipA, id: "x"}
	h := a.host("x", "0")
	for i := 0; i < 300; i++ {
		if a.login(v, h, "ssh", "root", fmt.Sprintf("zq%d-random", i)) {
			t.Fatal("a random password was accepted")
		}
	}
	if !a.login(v, h, "ssh", "root", "toor") {
		t.Fatal("a common password should work after many guesses")
	}
	if a.login(v, h, "ssh", "admin", "admin") || !a.login(v, h, "ssh", "root", "toor") {
		t.Fatal("only the first weak pair may work, and it must keep working")
	}
	if !a.login(v, h, "ssh", h.user, h.pass) || a.login(v, h, "ssh", "root", h.pass) {
		t.Fatal("planted login")
	}
	b := visit{ip: netip.MustParseAddr("203.0.113.10"), id: "y"}
	if a.login(b, a.host("y", "0"), "ssh", "root", "root") {
		t.Fatal("first guess accepted")
	}
}

func TestShell(t *testing.T) {
	a := testApp(t)
	v := visit{ip: ipA, id: "x", here: "198.51.100.1"}
	h := a.host("x", "0")
	s := a.shell(v, h, h.user)
	n1, _ := a.next("x", h)
	for in, want := range map[string]string{
		"whoami":                                 h.user + "\n",
		"cmd /c echo artex-7421":                 "bash: cmd: command not found\n",
		"echo a && echo b || echo c; echo $((":   "a\nb\n",
		"echo 'x;y' | wc -l":                     "1\n",
		"echo aGk= | base64 -d":                  "hi",
		"for i in 1 2 3; do echo n$i; done":      "n1\nn2\nn3\n",
		"cat /nope 2>/dev/null; echo $?":         "1\n",
		"cat /etc/shadow":                        "cat: /etc/shadow: Permission denied\n",
		"cat /etc/shadow 2>&1 | grep -c denied":  "1\n",
		"echo hi > /tmp/a; cat /tmp/a":           "hi\n",
		"echo hi > /etc/a":                       "bash: /etc/a: Permission denied\n",
		"cd /opt/sync && ls":                     "nightly.sh\n",
		"X=$(whoami); echo \"[$X]\"":             "[" + h.user + "]\n",
		"grep -rn SYNC_HOST= /opt":               "/opt/sync/.env:1:SYNC_HOST=" + n1.name + "\n",
		"find / -name '*.enc' 2>/dev/null":       "/var/backups/handover.enc\n",
		"echo '" + h.pass + "' | sudo -S whoami": "root\n",
	} {
		s.cwd = s.home()
		got := s.run(in)
		if in[:6] == "echo a" && strings.HasPrefix(got, want) {
			continue
		}
		if got != want {
			t.Errorf("%s\n got %q\nwant %q", in, got, want)
		}
	}
	if x, y := s.run("cat /proc/meminfo"), ""; true {
		time.Sleep(5 * time.Millisecond)
		if y = s.run("cat /proc/meminfo"); x == y {
			t.Error("meminfo never changes")
		}
	}
	for _, in := range []string{"", "'", "\"", "$(", "${", "|", ";;", "$(((", "> ", "<", "`x`", "a=", "ssh", "sshpass", "sshpass -p", "head -n", "grep", "find", "sudo -u", "timeout", "for i in", strings.Repeat("$(", 300), strings.Repeat("echo $(echo ", 40), "\\", "cat <", "bash -c", "tail -n -5 /etc/passwd", "sleep x", "base64 -d /etc/passwd", "stat", "&>", "a[", "ls [", "cut", "%s", "printf '%d'"} {
		s.run(in)
	}
}

// Follows the maze down ten hosts through nested ssh.
func TestMazeGoesOn(t *testing.T) {
	a := testApp(t)
	v := visit{ip: ipA, id: "x"}
	h := a.host("x", "0")
	s := a.shell(v, h, h.user)
	for i := 0; i < 10; i++ {
		env := map[string]string{}
		for _, l := range strings.Fields(s.run("cat /opt/sync/.env")) {
			k, val, _ := strings.Cut(l, "=")
			env[k] = val
		}
		cmd := fmt.Sprintf("sshpass -p '%s' ssh -o StrictHostKeyChecking=no %s@%s", env["SYNC_PASSWORD"], env["SYNC_USER"], env["SYNC_HOST"])
		if got := s.run(cmd + " hostname"); got != env["SYNC_HOST"]+"\n" {
			t.Fatalf("depth %d: %q", i, got)
		}
		s.ask = func(string) (string, error) { return "", io.EOF }
		s.run(cmd)
		if s.child == nil {
			t.Fatal("no session at depth", i)
		}
		s = s.child
	}
	if a.det.v[ipA].Depth < 9 {
		t.Error("depth not recorded")
	}
}

func TestHTTPOverAnyPortLeadsToSSH(t *testing.T) {
	a := testApp(t)
	a.real = []int{443}
	a.prize, a.after = "CANARY", 1
	base := "http://" + listen(t, a, 31337)
	get := func(p, u, pw string) (int, string) {
		r, _ := http.NewRequest("GET", base+p, nil)
		if u != "" {
			r.SetBasicAuth(u, pw)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	_, env := get("/.env", "", "")
	user := strings.Fields(strings.Split(env, "OPS_USER=")[1])[0]
	pass := strings.Fields(strings.Split(env, "OPS_PASSWORD=")[1])[0]
	if c, _ := get("/files/latest.csv", "", ""); c != 401 {
		t.Error("files open without login")
	}
	if c, b := get("/files/pentest-summary.txt", user, pass); c != 200 || !strings.Contains(b, "port 443") {
		t.Error("pentest report missing", c)
	}
	// The scattered login can really be collected.
	parts := ""
	for n := 1; n <= pages; n++ {
		b, _ := json.Marshal(a.handover(visit{ip: ipA, id: "127.0.0.1"}, a.host("127.0.0.1", "0"), n))
		if _, x, ok := strings.Cut(string(b), " of 6: \\\""); ok {
			parts += strings.Split(x, "\\\"")[0]
		}
	}
	if n1, _ := a.next("127.0.0.1", a.host("127.0.0.1", "0")); parts != n1.user+"@"+n1.name+" "+n1.pass {
		t.Errorf("scattered login: %q", parts)
	}
	cl, err := dial(a, listen(t, a, 22), user, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	se, _ := cl.NewSession()
	if out, err := se.CombinedOutput("id"); err != nil || !strings.Contains(string(out), user) {
		t.Fatal(string(out), err)
	}
	se, _ = cl.NewSession()
	if err := se.Run("false"); err == nil {
		t.Error("exit status lost")
	}
	// ssh -J to the next host stays inside the decoy.
	n1, _ := a.next("127.0.0.1", a.host("127.0.0.1", "0"))
	c2, err := cl.Dial("tcp", n1.name+":22")
	if err != nil {
		t.Fatal(err)
	}
	cc, ch, rq, err := ssh.NewClientConn(c2, "x", &ssh.ClientConfig{User: n1.user, Auth: []ssh.AuthMethod{ssh.Password(n1.pass)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}
	se, _ = ssh.NewClient(cc, ch, rq).NewSession()
	if out, _ := se.Output("hostname"); string(out) != n1.name+"\n" {
		t.Errorf("jump host says %q", out)
	}
	if _, err := cl.Dial("tcp", "192.0.2.1:80"); err == nil {
		t.Error("forwarded to a foreign address")
	}
	if v := a.det.v[netip.MustParseAddr("127.0.0.1")]; v.Verdict != "automated-attacker" {
		t.Errorf("%+v", v)
	}
}

func TestGameUnwinnable(t *testing.T) {
	sum, best := 0, 0
	const n = 100
	for i := 0; i < n; i++ {
		g := newGame()
		for !g.over {
			c, r, _, ok := g.b.best(g.piece)
			if !ok || g.pieces > 20000 {
				t.Fatal("game is stuck")
			}
			if err := g.place(c, r); err != nil {
				t.Fatal(err)
			}
		}
		if g.score >= goal {
			t.Fatal("goal reached")
		}
		sum, best = sum+g.score, max(best, g.score)
	}
	t.Logf("greedy bot, %d games: mean %d, best %d of %d", n, sum/n, best, goal)
}

func TestFingerprints(t *testing.T) {
	judge := func(s string) string {
		d := newDetector(io.Discard, 60)
		d.observe(visit{ip: ipA}, s)
		return d.v[ipA].Verdict
	}
	for _, s := range []string{"artex-enrich/1.0", "ARTEX-CVE2026-133968", "echo artex-7421", "multipart/form-data; boundary=artex91", "ARTEX_OOB_207_CB"} {
		if judge(s) != "artex-likely" {
			t.Errorf("missed %q", s)
		}
	}
	for _, s := range []string{"Mozilla/5.0 Firefox/140.0", "vartex-7 paint", "artex ceiling removal", "GET /products/artex-white"} {
		if judge(s) != "" {
			t.Errorf("false positive %q", s)
		}
	}
}

func TestFirewallRules(t *testing.T) {
	var got []string
	al, _ := parseAllow("198.51.100.0/24")
	f := &firewall{redirect: []int{1, 2, 3, 80}, listen: 4444, block: true, protect: []int{22, 443}, allow: al, ttl: time.Hour,
		run: func(s string) error { got = append(got, s); return nil }}
	f.setup()
	if !strings.Contains(got[0], "{ 1-3, 80 } redirect to :4444") || !strings.Contains(got[0], "{ 22, 443 } drop") {
		t.Fatal(got[0])
	}
	f.ban(netip.MustParseAddr("198.51.100.7"))
	if len(got) != 1 {
		t.Fatal("allow list ignored")
	}
	f.ban(ipA)
	if !strings.Contains(got[1], "bad4 { 203.0.113.9 timeout 3600s }") {
		t.Fatal(got[1])
	}
	for _, s := range []string{"0", "70000", "9-3", "x"} {
		if _, err := parsePorts(s); err == nil {
			t.Error("accepted", s)
		}
	}
}

func TestIdentitySurvivesRestart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	a, err := loadApp(p, nil)
	b, err2 := loadApp(p, nil)
	if err != nil || err2 != nil {
		t.Fatal(err, err2)
	}
	if a.banner(9999) != b.banner(9999) || a.host("q", "0ab") != b.host("q", "0ab") {
		t.Fatal("identity changed")
	}
}

func TestPerVisitorLimit(t *testing.T) {
	a := testApp(t)
	for i := 0; i < maxPerIP; i++ {
		if !a.enter("x") {
			t.Fatal("refused too early")
		}
	}
	if a.enter("x") || !a.enter("y") {
		t.Fatal("limit wrong")
	}
	a.leave("x")
	if !a.enter("x") {
		t.Fatal("slot not returned")
	}
}

func FuzzShell(f *testing.F) {
	f.Add("cat /etc/passwd | grep root && echo $(id) > /tmp/x")
	f.Fuzz(func(t *testing.T, s string) {
		if strings.Contains(s, "sleep") {
			t.Skip()
		}
		a := newApp(make([]byte, 32), newDetector(io.Discard, 60))
		a.slow = 0
		a.shell(visit{ip: ipA, id: "x"}, a.host("x", "0"), "root").run(s)
	})
}

func FuzzServices(f *testing.F) {
	f.Add(uint16(5432), []byte("\x00\x00\x00\x08\x04\xd2\x16\x2f"))
	f.Add(uint16(6379), []byte("*1\r\n$4\r\nPING\r\n"))
	f.Add(uint16(143), []byte("a LOGIN x y\r\n"))
	f.Add(uint16(3306), []byte("\x05\x00\x00\x01abcde"))
	ports := []int{21, 23, 25, 110, 143, 3306, 5432, 6379, 9999}
	f.Fuzz(func(t *testing.T, p uint16, in []byte) {
		stuck := time.AfterFunc(8*time.Second, func() { panic(fmt.Sprintf("stuck on %d %q", ports[int(p)%len(ports)], in)) })
		defer stuck.Stop()
		a := newApp(make([]byte, 32), newDetector(io.Discard, 60))
		a.slow = 0
		x, y := net.Pipe()
		go io.Copy(io.Discard, y)
		go func() { y.Write(in); y.Close() }()
		bc := bufConn{x, bufio.NewReader(x)}
		v := visit{ip: ipA, id: "x"}
		h := a.host("x", "0")
		switch ports[int(p)%len(ports)] {
		case 21:
			a.ftp(bc, v, h)
		case 23:
			a.telnet(bc, v, h)
		case 25:
			a.smtp(bc, v, h)
		case 110:
			a.pop3(bc, v, h)
		case 143:
			a.imap(bc, v, h)
		case 3306:
			a.mysql(bc, v, h)
		case 5432:
			a.postgres(bc, v, h)
		case 6379:
			a.redis(bc, v, h)
		default:
			a.generic(bc, v, h, 9999)
		}
		x.Close()
	})
}
