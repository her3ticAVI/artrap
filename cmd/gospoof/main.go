// GoSpoof answers on every port and keeps attack agents such as ARTEX busy.
//
// This file is part of a modified version of GoSpoof by Black Hills
// Information Security. See NOTICE.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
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
	bind := flag.String("bind", "", "listen on these ports directly instead, no firewall rules needed")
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
	case *flush:
		return runNft(dropTable)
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
	direct, err := parsePorts(*bind)
	if err != nil {
		return err
	}
	keep, err := parsePorts(*exclude)
	if err != nil {
		return err
	}
	for p := range listeningPorts() {
		if p == *port || slices.Contains(direct, p) {
			continue
		}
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
	if *redirect {
		for _, p := range ports {
			if !slices.Contains(keep, p) && p != *port {
				fw.redirect = append(fw.redirect, p)
			}
		}
	}
	det.onBlock = fw.ban
	client := &http.Client{Timeout: 10 * time.Second}
	det.onAlert = func(e event) {
		log.Printf("ALERT %s %s score=%d %s", e.Who.Verdict, e.IP, e.Who.Score, strings.Join(e.Who.Evidence, "; "))
		if *hook != "" {
			j, _ := json.Marshal(e)
			res, err := client.Post(*hook, "application/json", bytes.NewReader(j))
			if err != nil {
				log.Println("webhook failed:", err)
				return
			}
			res.Body.Close()
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	feed := newFeed()
	web := a.webServer()
	web.ErrorLog = log.New(discard{}, "", 0)
	go web.Serve(feed)
	defer web.Close()

	listen := []int{*port}
	if len(direct) > 0 && !*redirect {
		listen = direct
	}
	var lns []net.Listener
	defer func() {
		for _, l := range lns {
			l.Close()
		}
	}()
	for _, p := range listen {
		l, err := net.Listen("tcp", net.JoinHostPort(*ip, strconv.Itoa(p)))
		if err != nil {
			return fmt.Errorf("%w (is a real service using it? leave it out, or use -sT)", err)
		}
		lns = append(lns, l)
		go a.accept(l, feed)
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
		log.Println("answering on ports", ranges(listen))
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
