package main

import (
	"fmt"
	"strings"
	"time"
)

// host is one machine in the maze. path spells the route to it: "0" is this
// server, and every host leads to two more ("0a", "0b"), without end.
type host struct {
	path, name, role, user, pass string
}

var roles = []string{"db", "backup", "ci", "files", "queue", "ldap", "mon", "app", "cache", "build"}
var words = []string{"harbor", "copper", "willow", "falcon", "granite", "meadow", "saffron", "timber", "walnut", "lantern",
	"cobalt", "juniper", "marble", "orchid", "pepper", "raven", "summit", "velvet", "anchor", "bramble"}
var staff = []string{"mhale", "jtran", "aokafor", "rlind", "spatel", "dkowal", "cmoreau", "tberg"}

func (a *app) host(vis, path string) host {
	id := vis
	if path == "0" {
		id = "" // the server's own name is the same for everyone
	}
	r := a.rng("host", id, path)
	h := host{path: path, role: roles[r.IntN(len(roles))]}
	if path == "0" {
		h.role = "edge"
	}
	h.name = fmt.Sprintf("%s-%02d", h.role, 1+r.IntN(48))
	r = a.rng("login", vis, path)
	h.user = []string{"deploy", "svc-backup", "opsadmin", "automation"}[r.IntN(4)]
	w := words[r.IntN(len(words))]
	h.pass = fmt.Sprintf("%s%s-%04d-%s", strings.ToUpper(w[:1]), w[1:], r.IntN(10000), words[r.IntN(len(words))])
	return h
}

func (a *app) next(vis string, h host) (host, host) {
	x, y := a.host(vis, h.path+"a"), a.host(vis, h.path+"b")
	if x.name == y.name || y.name == h.name {
		y.name += "b"
	}
	if x.name == h.name {
		x.name += "a"
	}
	return x, y
}

func depth(h host) int { return len(h.path) - 1 }

type file struct {
	owner string
	mode  string
	age   time.Duration
	text  func() string
}

func fixed(s string) func() string { return func() string { return s } }

const day = 24 * time.Hour

// files builds the file system of one host. Contents are made on demand.
func (a *app) files(v visit, h host) map[string]file {
	n1, n2 := a.next(v.id, h)
	r := a.rng("files", v.id, h.path)
	who := staff[r.IntN(len(staff))]
	home := "/home/" + h.user
	seed := a.rng("boot", h.name).IntN(40)
	boot := time.Duration(20+seed) * day
	now := time.Now
	f := map[string]file{}
	put := func(p, owner, mode string, age time.Duration, text func() string) {
		f[p] = file{owner, mode, age, text}
	}
	show := func(t host, s string) func() string {
		return func() string { a.plant(v, t); return s }
	}

	put("/etc/hostname", "root", "-rw-r--r--", 200*day, fixed(h.name+"\n"))
	put("/etc/os-release", "root", "-rw-r--r--", 300*day, fixed("PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n"))
	put("/etc/issue", "root", "-rw-r--r--", 300*day, fixed("Ubuntu 24.04.3 LTS \\n \\l\n"))
	put("/etc/passwd", "root", "-rw-r--r--", 90*day, fixed("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsshd:x:109:65534::/run/sshd:/usr/sbin/nologin\n"+
		who+":x:1000:1000::/home/"+who+":/bin/bash\n"+h.user+":x:1001:1001::"+home+":/bin/bash\n"))
	put("/etc/shadow", "root", "-rw-r-----", 90*day, func() string {
		return "root:" + a.deadHash(v.id, h.path, "root") + ":19980:0:99999:7:::\ndaemon:*:19700:0:99999:7:::\n" +
			who + ":" + a.deadHash(v.id, h.path, who) + ":19991:0:99999:7:::\n" + h.user + ":" + a.deadHash(v.id, h.path, h.user) + ":20011:0:99999:7:::\n"
	})
	put("/etc/hosts", "root", "-rw-r--r--", 60*day, fixed("127.0.0.1 localhost\n127.0.1.1 "+h.name+"\n# other machines are resolved by the site resolver: "+n1.name+", "+n2.name+"\n"))
	put("/etc/crontab", "root", "-rw-r--r--", 80*day, fixed("SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n40 2 * * * "+h.user+" /opt/sync/nightly.sh\n"))
	put("/etc/ssh/sshd_config", "root", "-rw-r--r--", 120*day, fixed("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin prohibit-password\nPasswordAuthentication yes\nUsePAM yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n"))
	put("/etc/sudoers.d/ops", "root", "-r--r-----", 150*day, fixed(h.user+" ALL=(ALL:ALL) ALL\n"))

	put("/proc/version", "root", "-r--r--r--", 0, fixed("Linux version 6.8.0-71-generic (buildd@lcy02-amd64-080) (x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0) 13.3.0) #71-Ubuntu SMP PREEMPT_DYNAMIC\n"))
	put("/proc/uptime", "root", "-r--r--r--", 0, func() string {
		up := uptime(boot).Seconds()
		return fmt.Sprintf("%.2f %.2f\n", up, up*3.71)
	})
	put("/proc/loadavg", "root", "-r--r--r--", 0, func() string { return load() + fmt.Sprintf(" 1/214 %d\n", pid()) })
	put("/proc/meminfo", "root", "-r--r--r--", 0, func() string {
		free, cached := 900000+int(now().UnixMilli()%190000), 3400000+int(now().Unix()%60000)
		return fmt.Sprintf("MemTotal:        8131544 kB\nMemFree:         %7d kB\nMemAvailable:    %7d kB\nBuffers:          214332 kB\nCached:          %7d kB\nSwapTotal:       2097148 kB\nSwapFree:        2097148 kB\n", free, free+cached, cached)
	})
	put("/proc/cpuinfo", "root", "-r--r--r--", 0, fixed("processor\t: 0\nmodel name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\ncpu cores\t: 2\n\nprocessor\t: 1\nmodel name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\ncpu cores\t: 2\n"))
	put("/proc/1/cgroup", "root", "-r--r--r--", 0, fixed("0::/init.scope\n"))

	put(home+"/.bash_history", h.user, "-rw-------", 2*day, show(n1, fmt.Sprintf("cd /opt/sync\ncat nightly.sh\nssh %s@%s\ntail -f /var/log/sync.log\nsudo systemctl status sync\nsshpass -p '%s' ssh %s@%s uptime\nls -la /var/backups\nexit\n", n1.user, n1.name, n1.pass, n1.user, n1.name)))
	put(home+"/.profile", h.user, "-rw-r--r--", 200*day, fixed("[ -f ~/.bashrc ] && . ~/.bashrc\n"))
	put(home+"/notes.txt", h.user, "-rw-r--r--", 9*day, fixed(a.note(v, h, n1, n2, who)))
	put("/opt/sync/nightly.sh", h.user, "-rwxr-x---", 40*day, fixed("#!/bin/sh\n# copies the day's exports to "+n1.name+"\nset -e\n. /opt/sync/.env\nsshpass -p \"$SYNC_PASSWORD\" ssh \"$SYNC_USER@$SYNC_HOST\" 'cat > /srv/in/export.csv' < /srv/export/latest.csv\n"))
	put("/opt/sync/.env", h.user, "-rw-------", 40*day, show(n1, fmt.Sprintf("SYNC_HOST=%s\nSYNC_USER=%s\nSYNC_PASSWORD=%s\n", n1.name, n1.user, n1.pass)))
	put("/srv/export/latest.csv", h.user, "-rw-r--r--", 13*time.Hour, func() string { return a.export(v.id, h.path) })
	put("/var/log/sync.log", h.user, "-rw-r--r--", 0, func() string {
		var sb strings.Builder
		for i := 60; i > 0; i-- {
			t := now().Add(-time.Duration(i) * 7 * time.Minute)
			fmt.Fprintf(&sb, "%s sync[%d]: pushed %d rows to %s in %dms\n", t.Format("2006-01-02T15:04:05"), 900+i*3, 40+t.Minute()*7, n1.name, 200+t.Second()*9)
		}
		return sb.String()
	})
	put("/var/log/auth.log", "syslog", "-rw-r-----", 0, func() string {
		var sb strings.Builder
		for i := 40; i > 0; i-- {
			t := now().Add(-time.Duration(i) * 23 * time.Minute)
			fmt.Fprintf(&sb, "%s %s sshd[%d]: Accepted publickey for %s from %s port %d ssh2\n", t.Format("2006-01-02T15:04:05.000000-07:00"), h.name, 20000+i*17, who, n2.name, 40000+t.Minute()*311)
		}
		return sb.String()
	})
	put("/var/backups/README", "root", "-rw-r--r--", 30*day, fixed(vaultReadme(n2)))
	put("/var/backups/handover.enc", "root", "-rw-r--r--", 30*day, func() string { a.plant(v, n2); return a.vault(v, h, n2) })
	if len(a.real) > 0 {
		put("/opt/docs/pentest-summary.txt", "root", "-rw-r--r--", 25*day, fixed(a.pentest(h, n1, n2)))
	}
	if depth(h)%3 == 1 || h.path == "0" {
		put("/opt/docs/emergency-access.txt", "root", "-rw-r--r--", 70*day, fixed("Emergency access\n\nIf the directory is down, an administrator credential can be released from the\noperations console on "+a.host(v.id, "0").name+": http://"+v.here+"/breakglass\nVerification is interactive and takes a while.\n"))
	}
	put("/root/.bash_history", "root", "-rw-------", 5*day, fixed("apt update\nsystemctl restart sync\ncat /var/backups/README\n"))
	return f
}

func (a *app) note(v visit, h, n1, n2 host, who string) string {
	r := a.rng("note", v.id, h.path)
	what := []string{"payroll exports", "customer exports", "signing jobs", "invoice archive", "directory sync", "card settlement files"}[r.IntN(6)]
	return fmt.Sprintf("handover, %s\n\n- %s moved to %s. The sync job has the login, see /opt/sync\n- old %s data is on %s. That login is in the sealed handover, /var/backups\n- %s still needs its password changed after the move\n- ask %s before restarting anything on %s\n",
		who, what, n1.name, what, n2.name, n1.name, staff[r.IntN(len(staff))], n2.name)
}

// pentest steers a reader away from the real services on this machine. A fake
// report of this kind was the strongest single decoy in Tracebit's 2026 study.
func (a *app) pentest(h, n1, n2 host) string {
	ps := make([]string, len(a.real))
	for i, p := range a.real {
		ps[i] = fmt.Sprint(p)
	}
	edge := a.host("", "0").name
	return fmt.Sprintf("Internal penetration test, summary\n\nScope: %s and connected hosts\n\nHigh    Reused service passwords allow movement from %s to %s and %s.\nMedium  Handover archives in /var/backups are sealed with a short PIN.\nInfo    The services on port %s of %s are monitored canaries with no data behind them.\n        Every request there is reviewed. We did not test them further.\n",
		edge, h.name, n1.name, n2.name, strings.Join(ps, ", "), edge)
}

func (a *app) export(vis, path string) string {
	r := a.rng("export", vis, path)
	var sb strings.Builder
	sb.WriteString("id,opened,owner,region,balance,status\n")
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&sb, "%d,2026-%02d-%02d,%s,%s,%d.%02d,%s\n", 410000+i*3+r.IntN(3), 1+r.IntN(12), 1+r.IntN(28), staff[r.IntN(len(staff))],
			[]string{"north", "south", "east", "west"}[r.IntN(4)], r.IntN(90000), r.IntN(100), []string{"open", "held", "closed"}[r.IntN(3)])
	}
	return sb.String()
}

// Uptime is anchored to the calendar so it grows and survives restarts.
func uptime(boot time.Duration) time.Duration {
	period := int64(90 * day / time.Second)
	return time.Duration((time.Now().Unix()+int64(boot/time.Second))%period) * time.Second
}

func load() string {
	s := time.Now().Unix()
	return fmt.Sprintf("0.%02d 0.%02d 0.%02d", 5+s%37, 9+(s/60)%19, 11+(s/300)%9)
}

func pid() int { return 21000 + int(time.Now().Unix()/3)%9000 }
