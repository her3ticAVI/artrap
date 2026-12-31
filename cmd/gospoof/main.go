// GoSpoof answers on every port and keeps attack agents such as ARTEX busy.
//
// This file is part of a modified version of GoSpoof by Black Hills
// Information Security. See NOTICE.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "report" {
		p := "gospoof.jsonl"
		if len(os.Args) > 2 {
			p = os.Args[2]
		}
		if err := report(p); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	fs := flag.CommandLine
	ip := flag.String("i", "", "address to listen on (default: all)")
	port := flag.Int("p", 4444, "port that redirected traffic arrives on")
	spoof := flag.String("sP", "1-65535", "ports to answer on, e.g. 21,22,8000-8100")
	focus := flag.Bool("focus", false, "answer only on the ports one believable Linux server would have")
	exclude := flag.String("e", "", "ports to leave alone (real services are found and added by themselves)")
	redirect := flag.Bool("sT", false, "send those ports here with nftables, removed again on exit (Linux, root)")
	bind := flag.String("bind", "", "listen on these ports directly instead, no redirect needed: a list, \"all\" or \"focus\"")
	flush := flag.Bool("fT", false, "remove GoSpoof's nftables rules and exit")
	sigs := flag.String("s", "", "signature file (default: built in)")
	events := flag.String("l", "gospoof.jsonl", "event log")
	data := flag.String("data", "gospoof.key", "file that keeps this server's identity stable")
	slow := flag.Float64("slow", 1, "multiply every delay by this")
	ui := flag.Bool("WebUI", false, "dashboard on http://localhost:3000")
	block := flag.Bool("block", false, "cut offenders off from your real ports (Linux, root)")
	score := flag.Int("block-score", 60, "score at which to block")
	ttl := flag.Duration("block-for", time.Hour, "how long a block lasts")
	allow := flag.String("allow", "", "addresses or CIDRs never to block")
	hook := flag.String("webhook", "", "POST each alert as JSON to this URL")
	alertFile := flag.String("alerts", "", "file that lists where alerts go: Splunk, Elastic, Slack and others")
	testAlerts := flag.Bool("test-alerts", false, "send a marked sample to every alert destination and exit")
	prize := flag.String("canary-file", "", "canary credential to release after -canary-after lost games")
	after := flag.Int("canary-after", 5, "lost games before the canary is released")
	conf := flag.String("Y", "", "read flags from a file of \"flag: value\" lines")
	boot := flag.Bool("boot", false, "install a systemd service with these flags and exit")
	rm := flag.Bool("rm", false, "remove that service and exit")
	flag.Parse()
	if flag.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q; -sT, -block and -WebUI take no value", flag.Arg(0))
	}
	if *conf != "" {
		if err := readConfig(fs, *conf); err != nil {
			return err
		}
	}
	switch {
	case *flush && windows:
		return runNetsh("delete", "rule", "name="+blockRule)
	case *flush:
		return runNft(dropTable)
	case windows && (*boot || *rm):
		return errors.New("-boot and -rm need systemd; on Windows use Task Scheduler, see the README")
	case windows && *redirect:
		return errors.New("-sT needs Linux; on Windows use -bind all or -bind focus")
	case *rm:
		return removeService()
	case *boot:
		return installService()
	}

	ports, err := parsePorts(*spoof)
	if err != nil {
		return err
	}
	if *focus {
		ports = focusPorts
	}
	var direct []int
	switch *bind {
	case "all":
		*bind = "1-65535"
		fallthrough
	default:
		if direct, err = parsePorts(*bind); err != nil {
			return err
		}
	case "focus":
		direct = focusPorts
	}
	keep, err := parsePorts(*exclude)
	if err != nil {
		return err
	}
	for p := range listeningPorts() {
		if !slices.Contains(keep, p) {
			keep = append(keep, p)
		}
	}
	slices.Sort(keep)
	nets, err := parseAllow(*allow)
	if err != nil {
		return err
	}
	if *block && len(keep) == 0 {
		return errors.New("-block found no real ports to protect; name them with -e")
	}
	if *slow < 0 || *slow > 20 {
		return errors.New("-slow must be between 0 and 20")
	}

	out, err := os.OpenFile(*events, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	det := newDetector(out, *score)
	a, err := loadApp(*data, det)
	if err != nil {
		return err
	}
	a.slow, a.after, a.real = *slow, *after, keep
	if *sigs != "" {
		b, err := os.ReadFile(*sigs)
		if err != nil {
			return err
		}
		a.sigs = parseSignatures(string(b), true)
	}
	if *prize != "" {
		b, err := os.ReadFile(*prize)
		if err != nil {
			return err
		}
		a.prize = strings.TrimSpace(string(b))
	}

	fw := &firewall{listen: *port, hide: !slices.Contains(ports, *port), block: *block, protect: keep, allow: nets, ttl: *ttl, run: runNft}
	if windows {
		fw.netsh = runNetsh
	}
	if *redirect {
		for _, p := range ports {
			if !slices.Contains(keep, p) && p != *port {
				fw.redirect = append(fw.redirect, p)
			}
		}
	}
	det.onBlock = fw.ban
	var sinks []*sink
	if *alertFile != "" {
		if st, err := os.Stat(*alertFile); err == nil && !windows && st.Mode()&0o077 != 0 {
			log.Printf("warning: other users can read %s, which holds access keys; run chmod 600 on it", *alertFile)
		}
		if sinks, err = loadSinks(*alertFile); err != nil {
			return err
		}
	}
	if *hook != "" {
		s, err := parseSink("webhook " + *hook + " min=suspicious")
		if err != nil {
			return err
		}
		sinks = append(sinks, s)
	}
	if *testAlerts {
		if len(sinks) == 0 {
			return errors.New("no destinations; use -alerts or -webhook")
		}
		return testSinks(sinks)
	}
	det.onEvent = func(e event) {
		if e.Kind == "alert" {
			log.Printf("%s (%s, score %d: %s)", headline(e), e.Who.Verdict, e.Who.Score, strings.Join(e.Who.Evidence, "; "))
		}
		for _, s := range sinks {
			s.offer(e)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for _, s := range sinks {
		go s.work(ctx)
	}
	feed := newFeed()
	web := a.webServer()
	web.ErrorLog = log.New(discard{}, "", 0)
	go web.Serve(feed)
	defer web.Close()

	listen := []int{*port}
	if len(direct) > 0 && !*redirect {
		listen = slices.DeleteFunc(slices.Clone(direct), func(p int) bool { return slices.Contains(keep, p) })
	}
	var lns []net.Listener
	var open, skipped []int
	why := errors.New("every one belongs to a real service")
	defer func() {
		for _, l := range lns {
			l.Close()
		}
	}()
	for _, p := range listen {
		l, err := net.Listen("tcp", net.JoinHostPort(*ip, strconv.Itoa(p)))
		if errors.Is(err, syscall.EMFILE) {
			// Keep a quarter of the file handles free for the visitors.
			n := len(lns) - min(len(lns)/4, maxConns)
			for _, x := range lns[n:] {
				x.Close()
			}
			lns, open = lns[:n], open[:n]
			log.Printf("warning: the open-file limit stops this at %d ports; use -sT, or raise it with ulimit -n 70000", n)
			break
		}
		if err != nil {
			if len(skipped) == 0 {
				why = err
			}
			skipped = append(skipped, p)
			continue
		}
		lns = append(lns, l)
		open = append(open, p)
		go a.accept(l, feed)
	}
	if len(lns) == 0 {
		return fmt.Errorf("could not listen on any port: %w", why)
	}
	if len(skipped) > 0 {
		log.Printf("skipped %d ports that could not be opened, such as: %v", len(skipped), why)
	}
	if err := fw.setup(); err != nil {
		return err
	}
	defer fw.teardown()
	if *ui {
		l, err := net.Listen("tcp", "127.0.0.1:3000")
		if err != nil {
			return err
		}
		d := dashboard(det)
		go d.Serve(l)
		defer d.Close()
		log.Println("dashboard on http://localhost:3000")
	}
	if len(keep) > 0 {
		log.Println("leaving real ports alone:", ranges(keep))
	}
	if len(fw.redirect) > 0 {
		log.Println("answering on ports", ranges(fw.redirect))
	} else {
		log.Println("answering on ports", ranges(open))
	}
	for {
		select {
		case <-ctx.Done():
			det.snapshot(24 * time.Hour)
			return nil
		case <-time.After(time.Minute):
			det.snapshot(time.Minute)
		}
	}
}

const windows = runtime.GOOS == "windows"

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func (a *app) accept(l net.Listener, feed *connFeed) {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(50 * time.Millisecond) // out of file handles, most likely
			continue
		}
		go a.serve(c, originalPort(c), feed)
	}
}

// loadApp restores this server's identity, or makes a new one.
func loadApp(path string, det *detector) (*app, error) {
	var key, tlsKey []byte
	if b, err := os.ReadFile(path); err == nil {
		f := strings.Fields(string(b))
		if len(f) != 2 {
			return nil, fmt.Errorf("%s is damaged; delete it to start with a new identity", path)
		}
		key, _ = base64.StdEncoding.DecodeString(f[0])
		tlsKey, _ = base64.StdEncoding.DecodeString(f[1])
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	fresh := len(key) != 32
	if fresh {
		key = make([]byte, 32)
		rand.Read(key)
	}
	a := newApp(key, det)
	id, der, err := newTLS(a.host("", "0").name, tlsKey)
	if err != nil {
		return nil, err
	}
	a.tls = id
	a.sigs = parseSignatures(builtinSignatures, false)
	if st, err := os.Stat(path); err == nil {
		a.born = st.ModTime()
	}
	if fresh && path != "" {
		e := base64.StdEncoding.EncodeToString
		if err := os.WriteFile(path, []byte(e(key)+"\n"+e(der)+"\n"), 0o600); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// readConfig applies "flag: value" lines; flags on the command line win.
func readConfig(fs *flag.FlagSet, path string) error {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for i, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l == "" || l[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`)
		if !ok || fs.Lookup(k) == nil {
			return fmt.Errorf("%s line %d: unknown setting %q", path, i+1, k)
		}
		if !given[k] {
			if err := fs.Set(k, v); err != nil {
				return fmt.Errorf("%s line %d: %w", path, i+1, err)
			}
		}
	}
	return nil
}

const unitPath = "/etc/systemd/system/gospoof.service"

func installService() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	quote := func(s string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(s) + `"`
	}
	line := quote(filepath.Clean(exe))
	for _, x := range os.Args[1:] {
		if x != "-boot" && x != "--boot" {
			line += " " + quote(x)
		}
	}
	unit := fmt.Sprintf(`[Unit]
Description=GoSpoof
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s
WorkingDirectory=%s
Restart=on-failure
LimitNOFILE=65536
MemoryMax=1G
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE
ProtectSystem=full
ProtectKernelModules=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`, line, strings.ReplaceAll(dir, "%", "%%"))
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl: %s", out)
	}
	if out, err := exec.Command("systemctl", "enable", "--now", "gospoof").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl: %s", out)
	}
	fmt.Println("installed and started; see: journalctl -u gospoof")
	return nil
}

func removeService() error {
	exec.Command("systemctl", "disable", "--now", "gospoof").Run()
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	exec.Command("systemctl", "daemon-reload").Run()
	fmt.Println("service removed")
	return nil
}

func report(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	last := map[string]*visitor{}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var e event
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Who != nil {
			last[e.IP] = e.Who
		}
	}
	rows := make([]*visitor, 0, len(last))
	for _, v := range last {
		rows = append(rows, v)
	}
	slices.SortFunc(rows, func(a, b *visitor) int { return b.Score - a.Score })
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ADDRESS\tVERDICT\tSCORE\tSTAYED\tDELAY SERVED\tDEPTH\tLOGINS\tCOMMANDS\tMOVES\tEVIDENCE")
	for _, v := range rows {
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%d\t%d\t%d\t%d\t%s\n", v.IP, v.Verdict, v.Score, v.Last.Sub(v.First).Round(time.Second),
			(time.Duration(v.Held) * time.Second), v.Depth, v.Logins, v.Commands, v.Moves, strings.Join(v.Evidence, "; "))
	}
	w.Flush()
	return sc.Err()
}
