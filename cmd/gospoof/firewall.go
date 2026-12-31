package main

import (
	"fmt"
	"log"
	"net/netip"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// firewall owns one nftables table and never touches any other rule.
type firewall struct {
	redirect []int // decoy ports to send to listen
	listen   int
	hide     bool // listen is not a port to answer on, so drop direct visits
	block    bool
	protect  []int
	allow    []netip.Prefix
	ttl      time.Duration
	run      func(stdin string) error
	netsh    func(args ...string) error // set on Windows, used in place of nftables
}

func runNft(stdin string) error {
	c := exec.Command("nft", "-f", "-")
	c.Stdin = strings.NewReader(stdin)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

const blockRule = "GoSpoof block"

func runNetsh(args ...string) error {
	c := exec.Command("netsh", append([]string{"advfirewall", "firewall"}, args...)...)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

const dropTable = "add table inet gospoof\ndelete table inet gospoof\n"

func ranges(ports []int) string {
	ports = append([]int{}, ports...)
	sort.Ints(ports)
	var out []string
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && ports[j+1] <= ports[j]+1 {
			j++
		}
		if ports[i] == ports[j] {
			out = append(out, strconv.Itoa(ports[i]))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", ports[i], ports[j]))
		}
		i = j + 1
	}
	return strings.Join(out, ", ")
}

func (f *firewall) rules() string {
	s := dropTable + "table inet gospoof {\n"
	if f.block {
		p := ranges(f.protect)
		s += fmt.Sprintf(`  set bad4 { type ipv4_addr; flags timeout; }
  set bad6 { type ipv6_addr; flags timeout; }
  chain guard {
    type filter hook prerouting priority -150; policy accept;
    ip saddr @bad4 tcp dport { %s } drop
    ip6 saddr @bad6 tcp dport { %s } drop
  }
`, p, p)
	}
	if f.hide && len(f.redirect) > 0 {
		s += fmt.Sprintf(`  chain hide {
    type filter hook prerouting priority -150; policy accept;
    iif != lo tcp dport %d reject with tcp reset
  }
`, f.listen)
	}
	if len(f.redirect) > 0 {
		s += fmt.Sprintf(`  chain decoy {
    type nat hook prerouting priority -100; policy accept;
    fib daddr type local tcp dport { %s } redirect to :%d
  }
`, ranges(f.redirect), f.listen)
	}
	return s + "}\n"
}

func (f *firewall) setup() error {
	if !f.block && len(f.redirect) == 0 {
		return nil
	}
	if f.netsh != nil {
		f.teardown() // left over from a crash
		return nil
	}
	return f.run(f.rules())
}

func (f *firewall) teardown() {
	if f.netsh != nil {
		if f.block {
			f.netsh("delete", "rule", "name="+blockRule) // fails when there is none
		}
		return
	}
	if f.block || len(f.redirect) > 0 {
		if err := f.run(dropTable); err != nil {
			log.Println(err)
		}
	}
}

func (f *firewall) ban(ip netip.Addr) {
	for _, p := range f.allow {
		if p.Contains(ip) {
			log.Println("not blocking allow-listed address", ip)
			return
		}
	}
	if len(f.protect) == 0 {
		return
	}
	set := "bad4"
	if ip.Is6() {
		set = "bad6"
	}
	cmd := fmt.Sprintf("add element inet gospoof %s { %s timeout %ds }", set, ip.WithZone(""), int(f.ttl.Seconds()))
	if !f.block {
		log.Printf("would block %s from port %s (add -block to do it)", ip, ranges(f.protect))
		return
	}
	var err error
	if f.netsh != nil {
		// Windows has no rules that expire, so take it back ourselves.
		err = f.netsh("add", "rule", "name="+blockRule, "dir=in", "action=block", "protocol=TCP", "localport="+strings.ReplaceAll(ranges(f.protect), " ", ""), "remoteip="+ip.WithZone("").String())
		if err == nil {
			time.AfterFunc(f.ttl, func() { f.netsh("delete", "rule", "name="+blockRule, "remoteip="+ip.WithZone("").String()) })
		}
	} else {
		err = f.run(cmd + "\n")
	}
	if err != nil {
		log.Println("block failed:", err)
		return
	}
	log.Println("blocked", ip, "from port", ranges(f.protect), "for", f.ttl)
}

func parseAllow(s string) ([]netip.Prefix, error) {
	out := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		pre, err := netip.ParsePrefix(p)
		if err != nil {
			a, err := netip.ParseAddr(p)
			if err != nil {
				return nil, fmt.Errorf("bad address %q", p)
			}
			pre = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, pre)
	}
	return out, nil
}

// parsePorts reads "22,80,8000-8010". A colon also works, as in iptables.
func parsePorts(s string) ([]int, error) {
	seen := map[int]bool{}
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		lo, hi, isRange := strings.Cut(strings.ReplaceAll(p, ":", "-"), "-")
		a, err := strconv.Atoi(lo)
		b := a
		if err == nil && isRange {
			b, err = strconv.Atoi(hi)
		}
		if err != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("bad port or range %q", p)
		}
		for ; a <= b; a++ {
			seen[a] = true
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}
