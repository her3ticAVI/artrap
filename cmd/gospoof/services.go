package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const maxConnLife = 45 * time.Minute

var wellKnown = map[int]string{21: "ftp", 2121: "ftp", 22: "ssh", 2222: "ssh", 22222: "ssh", 23: "telnet", 2323: "telnet",
	25: "smtp", 587: "smtp", 465: "smtp", 110: "pop3", 995: "pop3", 143: "imap", 993: "imap", 3306: "mysql",
	5432: "postgres", 6379: "redis", 80: "http", 443: "http", 8000: "http", 8080: "http", 8443: "http", 8888: "http", 9200: "http", 6443: "http", 11434: "http"}

var tlsFirst = map[int]bool{443: true, 465: true, 993: true, 995: true, 8443: true, 6443: true}

// focusPorts is a set that one real Linux server could plausibly have open.
var focusPorts = []int{21, 22, 25, 80, 110, 143, 443, 587, 993, 995, 3306, 5432, 6379, 8080, 8443}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// serve handles one accepted connection from start to end.
func (a *app) serve(c net.Conn, port int, web *connFeed) {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		c.Close()
		return
	}
	ip := ap.Addr().Unmap()
	v := visit{ip: ip, id: visitorID(ip), port: port}
	if h, _, err := net.SplitHostPort(c.LocalAddr().String()); err == nil {
		v.here = h
	}
	if !a.enter(v.id) {
		c.Close()
		return
	}
	handedOff := false
	defer func() {
		if e := recover(); e != nil {
			log.Println("recovered from a bad session:", e)
		}
		if !handedOff {
			c.Close()
			a.leave(v.id)
		}
	}()
	a.det.connect(v)
	c.SetDeadline(time.Now().Add(maxConnLife))
	bc := bufConn{c, bufio.NewReader(c)}
	kind := wellKnown[port]

	// Clients that talk first get the protocol they speak, on any port.
	wait := 700 * time.Millisecond
	if kind == "http" || kind == "postgres" || kind == "redis" || tlsFirst[port] {
		wait = 30 * time.Second
	} else if kind != "" {
		wait = 0
	}
	first := bc.peek(wait)
	if len(first) > 1 && first[0] == 0x16 && first[1] == 3 && (kind == "" || kind == "http" || tlsFirst[port]) {
		tc := tls.Server(bc, a.tls.config)
		c.SetDeadline(time.Now().Add(20 * time.Second))
		if tc.Handshake() != nil {
			return
		}
		c.SetDeadline(time.Now().Add(maxConnLife))
		bc = bufConn{tc, bufio.NewReader(tc)}
		if kind == "" || kind == "http" {
			first = bc.peek(15 * time.Second)
		}
	} else if tlsFirst[port] && kind != "http" {
		return
	}
	switch {
	case kind == "" && looksHTTP(first), kind == "http":
		if len(first) == 0 {
			return
		}
		if !looksHTTP(first) {
			a.det.observe(v, string(first))
			io.WriteString(bc, "HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		handedOff = web.give(&webConn{Conn: bc, v: v, done: func() { a.leave(v.id) }})
		return
	case kind == "" && bytes.HasPrefix(first, []byte("SSH-")):
		kind = "ssh"
	}
	h := a.host(v.id, "0")
	switch kind {
	case "ssh":
		a.serveSSH(bc, v, h)
	case "telnet":
		a.telnet(bc, v, h)
	case "ftp":
		a.ftp(bc, v, h)
	case "smtp":
		a.smtp(bc, v, h)
	case "pop3":
		a.pop3(bc, v, h)
	case "imap":
		a.imap(bc, v, h)
	case "mysql":
		a.mysql(bc, v, h)
	case "postgres":
		a.postgres(bc, v, h)
	case "redis":
		a.redis(bc, v, h)
	default:
		a.generic(bc, v, h, port)
	}
}

func (b bufConn) peek(wait time.Duration) []byte {
	if wait == 0 {
		return nil
	}
	b.SetReadDeadline(time.Now().Add(wait))
	b.r.Peek(1)
	b.SetReadDeadline(time.Now().Add(maxConnLife))
	p, _ := b.r.Peek(min(b.r.Buffered(), 16))
	return p
}

func looksHTTP(b []byte) bool {
	for _, m := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "PROPFIND "} {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return false
}

func (b bufConn) say(s string) error { _, err := io.WriteString(b, s); return err }

// readLine waits up to three minutes for a line of sane length.
func (b bufConn) readLine() (string, error) {
	b.SetReadDeadline(time.Now().Add(3 * time.Minute))
	var out []byte
	for {
		c, err := b.r.ReadByte()
		if err != nil {
			return string(out), err
		}
		if c == '\n' {
			return strings.TrimRight(string(out), "\r"), nil
		}
		if out = append(out, c); len(out) > 8192 {
			return "", io.ErrShortBuffer
		}
	}
}

func word(s string) (string, string) {
	c, r, _ := strings.Cut(strings.TrimSpace(s), " ")
	return strings.ToUpper(c), strings.TrimSpace(r)
}

// generic is every port without a service of its own: a stable banner, then
// slow and unhelpful answers.
func (a *app) generic(c bufConn, v visit, h host, port int) {
	if c.say(a.banner(port)) != nil {
		return
	}
	for i := 0; i < 25; i++ {
		l, err := c.readLine()
		if l != "" {
			a.det.observe(v, l)
		}
		if err != nil {
			return
		}
		a.hold(v, time.Duration(2+i/3)*time.Second)
		cmd, _ := word(l)
		switch cmd {
		case "QUIT", "EXIT", "BYE":
			c.say("221 Goodbye\r\n")
			return
		case "USER", "LOGIN":
			c.say("331 Password required\r\n")
		case "PASS", "PASSWORD":
			_, p := word(l)
			a.login(v, h, "port "+strconv.Itoa(port), "", p+"\x00")
			c.say("530 Login incorrect\r\n")
		default:
			c.say("500 Command not recognized\r\n")
		}
	}
}

func (a *app) telnet(c bufConn, v visit, h host) {
	t := &terminal{br: c.r, w: c, telnet: true}
	io.WriteString(t, "Ubuntu 24.04.3 LTS\n")
	for i := 0; i < 5; i++ {
		c.SetReadDeadline(time.Now().Add(3 * time.Minute))
		u, err := t.line(h.name+" login: ", true)
		if err != nil {
			return
		}
		p, err := t.line("Password: ", false)
		if err != nil {
			return
		}
		if a.login(v, h, "telnet", u, p) {
			a.det.flag(v.ip, "logged in to the telnet decoy", 25)
			sh := a.shell(v, h, u)
			sh.ask = func(p string) (string, error) { return t.line(p, false) }
			sh.session(func(p string) (string, error) {
				c.SetReadDeadline(time.Now().Add(5 * time.Minute))
				return t.line(p, true)
			}, t)
			return
		}
		io.WriteString(t, "\nLogin incorrect\n")
	}
}

func (a *app) ftp(c bufConn, v visit, h host) {
	c.say("220 (vsFTPd 3.0.5)\r\n")
	user, in := "", false
	for i := 0; i < 400; i++ {
		l, err := c.readLine()
		if err != nil {
			return
		}
		a.det.observe(v, l)
		cmd, arg := word(l)
		out := "530 Please login with USER and PASS."
		switch {
		case cmd == "USER":
			user, out = arg, "331 Please specify the password."
		case cmd == "PASS":
			if in = a.login(v, h, "ftp", user, arg); in {
				out = "230 Login successful."
			} else {
				out = "530 Login incorrect."
			}
		case cmd == "QUIT":
			c.say("221 Goodbye.\r\n")
			return
		case cmd == "SYST":
			out = "215 UNIX Type: L8"
		case cmd == "FEAT":
			out = "211-Features:\r\n EPSV\r\n PASV\r\n SIZE\r\n UTF8\r\n211 End"
		case !in:
		case cmd == "PWD":
			out = "257 \"/\" is the current directory"
		case cmd == "TYPE" || cmd == "CWD" || cmd == "MODE" || cmd == "OPTS":
			out = "250 OK."
		case cmd == "STAT" && arg != "": // listing on the control connection
			out = "213-Status follows:\r\n-rw-------    1 1001     1001          412 handover.env\r\n-rw-r--r--    1 1001     1001        20310 latest.csv\r\n213 End of status"
		case cmd == "SIZE":
			out = "213 412"
		case cmd == "PASV" || cmd == "EPSV" || cmd == "PORT" || cmd == "EPRT" || cmd == "LIST" || cmd == "NLST" || cmd == "RETR" || cmd == "STOR":
			a.hold(v, 12*time.Second)
			out = "425 Failed to establish connection."
		default:
			out = "500 Unknown command."
		}
		a.hold(v, 300*time.Millisecond)
		if c.say(out+"\r\n") != nil {
			return
		}
	}
}

func unbase64(s string) string {
	b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	return string(b)
}

func (a *app) smtp(c bufConn, v visit, h host) {
	c.say("220 " + h.name + " ESMTP Postfix (Ubuntu)\r\n")
	for i := 0; i < 200; i++ {
		l, err := c.readLine()
		if err != nil {
			return
		}
		a.det.observe(v, l)
		cmd, arg := word(l)
		out := "502 5.5.2 Error: command not recognized"
		switch cmd {
		case "HELO":
			out = "250 " + h.name
		case "EHLO":
			out = "250-" + h.name + "\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-AUTH PLAIN LOGIN\r\n250-ENHANCEDSTATUSCODES\r\n250 8BITMIME"
		case "NOOP", "RSET":
			out = "250 2.0.0 Ok"
		case "VRFY":
			a.hold(v, 3*time.Second)
			out = "252 2.0.0 " + arg
		case "QUIT":
			c.say("221 2.0.0 Bye\r\n")
			return
		case "MAIL", "RCPT", "DATA":
			out = "530 5.7.0 Authentication required" // never relays mail
		case "AUTH":
			kind, first := word(arg)
			u, p := "", ""
			if kind == "PLAIN" {
				if first == "" {
					c.say("334 \r\n")
					first, _ = c.readLine()
				}
				if f := strings.Split(unbase64(first), "\x00"); len(f) == 3 {
					u, p = f[1], f[2]
				}
			} else {
				if first == "" {
					c.say("334 VXNlcm5hbWU6\r\n")
					first, _ = c.readLine()
				}
				u = unbase64(first)
				c.say("334 UGFzc3dvcmQ6\r\n")
				x, _ := c.readLine()
				p = unbase64(x)
			}
			out = "535 5.7.8 Error: authentication failed: "
			if a.login(v, h, "smtp", u, p) {
				a.hold(v, 8*time.Second)
				out = "454 4.7.0 Temporary authentication failure: Connection lost to authentication server"
			}
		}
		if c.say(out+"\r\n") != nil {
			return
		}
	}
}

func (a *app) mail(v visit, h host) string {
	n1, n2 := a.next(v.id, h)
	return "From: " + staff[2] + "\r\nTo: " + h.user + "\r\nSubject: move to " + n1.name + "\r\n\r\n" + strings.ReplaceAll(a.note(v, h, n1, n2, staff[2]), "\n", "\r\n")
}

func (a *app) pop3(c bufConn, v visit, h host) {
	c.say("+OK Dovecot (Ubuntu) ready.\r\n")
	user, in := "", false
	for i := 0; i < 200; i++ {
		l, err := c.readLine()
		if err != nil {
			return
		}
		a.det.observe(v, l)
		cmd, arg := word(l)
		m := a.mail(v, h)
		out := "-ERR Unknown command."
		switch {
		case cmd == "USER":
			user, out = arg, "+OK"
		case cmd == "PASS":
			if in = a.login(v, h, "pop3", user, arg); in {
				out = "+OK Logged in."
			} else {
				out = "-ERR [AUTH] Authentication failed."
			}
		case cmd == "CAPA":
			out = "+OK\r\nCAPA\r\nTOP\r\nUSER\r\n."
		case cmd == "QUIT":
			c.say("+OK Logging out\r\n")
			return
		case in && cmd == "STAT":
			out = fmt.Sprintf("+OK 1 %d", len(m))
		case in && cmd == "LIST":
			out = fmt.Sprintf("+OK 1 messages:\r\n1 %d\r\n.", len(m))
		case in && (cmd == "RETR" || cmd == "TOP"):
			a.hold(v, 2*time.Second)
			out = "+OK\r\n" + m + "\r\n."
		}
		if c.say(out+"\r\n") != nil {
			return
		}
	}
}

func (a *app) imap(c bufConn, v visit, h host) {
	c.say("* OK [CAPABILITY IMAP4rev1 LITERAL+ ID ENABLE IDLE AUTH=PLAIN] Dovecot (Ubuntu) ready.\r\n")
	in := false
	for i := 0; i < 200; i++ {
		l, err := c.readLine()
		if err != nil {
			return
		}
		a.det.observe(v, l)
		tag, rest, _ := strings.Cut(l, " ")
		cmd, arg := word(rest)
		m := a.mail(v, h)
		out := tag + " BAD Error in IMAP command: Unknown command."
		switch {
		case cmd == "CAPABILITY":
			out = "* CAPABILITY IMAP4rev1 LITERAL+ ID ENABLE IDLE AUTH=PLAIN\r\n" + tag + " OK Pre-login capabilities listed."
		case cmd == "LOGIN":
			u, p := word(strings.ReplaceAll(arg, `"`, ""))
			if in = a.login(v, h, "imap", strings.ToLower(u), p); in {
				out = tag + " OK Logged in"
			} else {
				out = tag + " NO [AUTHENTICATIONFAILED] Authentication failed."
			}
		case cmd == "LOGOUT":
			c.say("* BYE Logging out\r\n" + tag + " OK Logout completed.\r\n")
			return
		case !in:
		case cmd == "LIST":
			out = "* LIST (\\HasNoChildren) \"/\" INBOX\r\n" + tag + " OK List completed."
		case cmd == "SELECT", cmd == "EXAMINE":
			out = "* 1 EXISTS\r\n" + tag + " OK [READ-WRITE] Select completed."
		case cmd == "SEARCH":
			out = "* SEARCH 1\r\n" + tag + " OK Search completed."
		case cmd == "FETCH":
			a.hold(v, 2*time.Second)
			out = fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s)\r\n%s OK Fetch completed.", len(m), m, tag)
		}
		if c.say(out+"\r\n") != nil {
			return
		}
	}
}

func (a *app) mysql(c bufConn, v visit, h host) {
	salt := make([]byte, 20)
	rand.Read(salt)
	for i := range salt {
		salt[i] = salt[i]%90 + 33
	}
	var g bytes.Buffer
	g.WriteString("\x0a8.0.43-0ubuntu0.24.04.1\x00")
	binary.Write(&g, binary.LittleEndian, uint32(pid()))
	g.Write(salt[:8])
	g.WriteString("\x00\xff\xf7\xff\x02\x00\xff\xc3\x15" + strings.Repeat("\x00", 10))
	g.Write(salt[8:])
	g.WriteString("\x00mysql_native_password\x00")
	send := func(n byte, b []byte) { c.Write(append([]byte{byte(len(b)), byte(len(b) >> 8), 0, n}, b...)) }
	send(0, g.Bytes())
	c.SetReadDeadline(time.Now().Add(time.Minute))
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return
	}
	n := int(head[0]) | int(head[1])<<8 | int(head[2])<<16
	if n > 4096 {
		return
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		return
	}
	user := ""
	if len(b) > 32 {
		user = string(bytes.SplitN(b[32:], []byte{0}, 2)[0])
	}
	a.login(v, h, "mysql", user, "(hashed)")
	send(head[3]+1, []byte("\xff\x15\x04#28000Access denied for user '"+user+"'@'"+v.ip.String()+"' (using password: YES)"))
}

func (a *app) postgres(c bufConn, v visit, h host) {
	msg := func(t byte, b string) string {
		n := make([]byte, 4)
		binary.BigEndian.PutUint32(n, uint32(len(b)+4))
		return string(t) + string(n) + b
	}
	fail := func(code, text string) string {
		return msg('E', "SFATAL\x00VFATAL\x00C"+code+"\x00M"+text+"\x00\x00")
	}
	read := func(typed bool) (byte, string, bool) {
		c.SetReadDeadline(time.Now().Add(5 * time.Minute))
		t := byte(0)
		if typed {
			var err error
			if t, err = c.r.ReadByte(); err != nil {
				return 0, "", false
			}
		}
		n := make([]byte, 4)
		if _, err := io.ReadFull(c, n); err != nil {
			return 0, "", false
		}
		l := int(binary.BigEndian.Uint32(n)) - 4
		if l < 0 || l > 64<<10 {
			return 0, "", false
		}
		b := make([]byte, l)
		_, err := io.ReadFull(c, b)
		return t, string(b), err == nil
	}
	user := ""
	for i := 0; ; i++ {
		_, b, ok := read(false)
		if !ok || len(b) < 4 || i > 3 {
			return
		}
		if b[:4] == "\x04\xd2\x16\x2f" || b[:4] == "\x04\xd2\x16\x30" { // TLS or GSS request
			c.say("N")
			continue
		}
		if b[:2] != "\x00\x03" {
			c.say(fail("0A000", fmt.Sprintf("unsupported frontend protocol %d.%d: server supports 3.0 to 3.0\x00Fpostmaster.c\x00L2190\x00RProcessStartupPacket",
				binary.BigEndian.Uint16([]byte(b)), binary.BigEndian.Uint16([]byte(b[2:])))))
			return
		}
		f := strings.Split(b[4:], "\x00")
		for j := 0; j+1 < len(f); j += 2 {
			if f[j] == "user" {
				user = f[j+1]
			}
		}
		break
	}
	c.say(msg('R', "\x00\x00\x00\x03"))
	_, pw, ok := read(true)
	if !ok {
		return
	}
	if !a.login(v, h, "postgres", user, strings.TrimRight(pw, "\x00")) {
		c.say(fail("28P01", "password authentication failed for user \""+user+"\""))
		return
	}
	a.det.flag(v.ip, "logged in to the database decoy", 25)
	c.say(msg('R', "\x00\x00\x00\x00") + msg('S', "server_version\x0016.9 (Ubuntu 16.9-0ubuntu0.24.04.1)\x00") + msg('S', "client_encoding\x00UTF8\x00") + msg('Z', "I"))
	n1, _ := a.next(v.id, h)
	for i := 0; i < 500; i++ {
		t, q, ok := read(true)
		if !ok || t == 'X' {
			return
		}
		if t == 'S' {
			c.say(msg('Z', "I"))
			continue
		}
		if t != 'Q' {
			if t == 'P' {
				c.say(msg('E', "SERROR\x00C0A000\x00Mprepared statements are disabled by the connection pooler\x00\x00"))
			}
			continue
		}
		q = strings.TrimRight(q, "\x00")
		a.det.note(v, "query", q)
		a.hold(v, 1500*time.Millisecond)
		cols, rows := pgAnswer(a, v, n1, strings.ToLower(q))
		var o strings.Builder
		if cols == nil {
			name := strings.Trim(strings.Join(strings.Fields(q), " "), ";")
			o.WriteString(msg('E', "SERROR\x00C42501\x00Mpermission denied: "+name[:min(60, len(name))]+"\x00\x00"))
		} else {
			d := string([]byte{0, byte(len(cols))})
			for _, x := range cols {
				d += x + "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x19\xff\xff\xff\xff\xff\xff\x00\x00"
			}
			o.WriteString(msg('T', d))
			for _, r := range rows {
				d := string([]byte{0, byte(len(r))})
				for _, x := range r {
					n := make([]byte, 4)
					binary.BigEndian.PutUint32(n, uint32(len(x)))
					d += string(n) + x
				}
				o.WriteString(msg('D', d))
			}
			o.WriteString(msg('C', fmt.Sprintf("SELECT %d\x00", len(rows))))
		}
		if c.say(o.String()+msg('Z', "I")) != nil {
			return
		}
	}
}

func pgAnswer(a *app, v visit, n1 host, q string) ([]string, [][]string) {
	switch {
	case !strings.HasPrefix(strings.TrimSpace(q), "select"):
		return nil, nil
	case strings.Contains(q, "version()"):
		return []string{"version"}, [][]string{{"PostgreSQL 16.9 (Ubuntu 16.9-0ubuntu0.24.04.1) on x86_64-pc-linux-gnu, 64-bit"}}
	case strings.Contains(q, "pg_database"):
		return []string{"datname"}, [][]string{{"postgres"}, {"ops"}}
	case strings.Contains(q, "pg_class") || strings.Contains(q, "pg_tables") || strings.Contains(q, "information_schema.tables"):
		return []string{"Schema", "Name", "Type", "Owner"}, [][]string{{"public", "exports", "table", "ops"}, {"public", "host_access", "table", "ops"}}
	case strings.Contains(q, "host_access"):
		a.plant(v, n1)
		return []string{"host", "login", "secret", "note"}, [][]string{{n1.name, n1.user, n1.pass, "reach it over ssh from " + a.host("", "0").name}}
	case strings.Contains(q, "exports"):
		var rows [][]string
		for i, l := range strings.Split(a.export(v.id, "pg"), "\n") {
			if f := strings.Split(l, ","); i > 0 && len(f) == 6 {
				rows = append(rows, f)
			}
		}
		if strings.Contains(q, "count(") {
			return []string{"count"}, [][]string{{strconv.Itoa(len(rows))}}
		}
		return []string{"id", "opened", "owner", "region", "balance", "status"}, rows
	case strings.Contains(q, "current_user"):
		return []string{"current_user"}, [][]string{{"ops"}}
	}
	return []string{"?column?"}, [][]string{{"1"}}
}

func (a *app) redis(c bufConn, v visit, h host) {
	bulk := func(s string) string { return fmt.Sprintf("$%d\r\n%s\r\n", len(s), s) }
	list := func(xs ...string) string {
		o := fmt.Sprintf("*%d\r\n", len(xs))
		for _, x := range xs {
			o += bulk(x)
		}
		return o
	}
	n1, _ := a.next(v.id, h)
	keys := map[string]string{
		"config:sync:host":  n1.name,
		"config:sync:login": n1.user + ":" + n1.pass,
		"config:console":    h.user + ":" + h.pass,
		"session:count":     strconv.Itoa(40 + time.Now().Minute()),
	}
	in := false
	for i := 0; i < 2000; i++ {
		l, err := c.readLine()
		if err != nil {
			return
		}
		args := strings.Fields(l)
		if strings.HasPrefix(l, "*") {
			n, _ := strconv.Atoi(l[1:])
			if n < 1 || n > 64 {
				return
			}
			args = nil
			for ; n > 0; n-- {
				s, err := c.readLine()
				size, e2 := strconv.Atoi(strings.TrimPrefix(s, "$"))
				if err != nil || e2 != nil || size < 0 || size > 16<<10 {
					return
				}
				b := make([]byte, size+2)
				if _, err := io.ReadFull(c, b); err != nil {
					return
				}
				args = append(args, string(b[:size]))
			}
		}
		if len(args) == 0 {
			continue
		}
		a.det.observe(v, strings.Join(args, " "))
		out := "-NOAUTH Authentication required.\r\n"
		switch cmd := strings.ToUpper(args[0]); {
		case cmd == "AUTH" && len(args) > 1:
			u := ""
			if len(args) > 2 && args[1] != "default" {
				u = args[1]
			}
			if in = a.login(v, h, "redis", u, args[len(args)-1]); in {
				out = "+OK\r\n"
			} else {
				out = "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
			}
		case cmd == "QUIT":
			c.say("+OK\r\n")
			return
		case cmd == "POST" || cmd == "HOST:": // as Redis does for stray HTTP
			return
		case !in:
			a.hold(v, 500*time.Millisecond)
		case cmd == "PING":
			out = "+PONG\r\n"
		case cmd == "INFO":
			out = bulk(fmt.Sprintf("# Server\r\nredis_version:7.0.15\r\nos:Linux 6.8.0-71-generic x86_64\r\nuptime_in_seconds:%d\r\n# Keyspace\r\ndb0:keys=%d,expires=0\r\n", int(uptime(30*day).Seconds()), len(keys)))
		case cmd == "KEYS" || cmd == "SCAN":
			ks := []string{"config:console", "config:sync:host", "config:sync:login", "session:count"}
			if out = list(ks...); cmd == "SCAN" {
				out = "*2\r\n" + bulk("0") + out
			}
		case cmd == "TYPE":
			out = "+string\r\n"
		case cmd == "GET" && len(args) > 1:
			a.hold(v, time.Second)
			if x, ok := keys[args[1]]; ok {
				if strings.Contains(args[1], "login") {
					a.plant(v, n1)
				}
				out = bulk(x)
			} else {
				out = "$-1\r\n"
			}
		case cmd == "CONFIG" || cmd == "SLAVEOF" || cmd == "REPLICAOF" || cmd == "MODULE" || cmd == "EVAL" || cmd == "SET" || cmd == "SAVE":
			a.det.flag(v.ip, "tried to change the redis decoy", 25)
			a.hold(v, 3*time.Second)
			out = "-NOPERM this user has no permissions to run the '" + strings.ToLower(cmd) + "' command\r\n"
		default:
			out = "-ERR unknown command '" + args[0] + "'\r\n"
		}
		if c.say(out) != nil {
			return
		}
	}
}

type tlsIdentity struct{ config *tls.Config }

// newTLS makes a certificate of our own; shared honeypot certificates are on
// public block lists. The key is stored with the seed so it stays the same.
func newTLS(name string, der []byte) (*tlsIdentity, []byte, error) {
	var key *ecdsa.PrivateKey
	if len(der) > 0 {
		key, _ = x509.ParseECPrivateKey(der)
	}
	if key == nil {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, nil, err
		}
		if der, err = x509.MarshalECPrivateKey(key); err != nil {
			return nil, nil, err
		}
	}
	from := time.Now().Truncate(90 * day).Add(-90 * day)
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	t := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(pub[len(pub)-16:]), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: from, NotAfter: from.Add(3650 * day), KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	cert, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	return &tlsIdentity{&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}}}, der, nil
}
