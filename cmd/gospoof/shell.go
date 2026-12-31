package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// shell is an imitation: it computes text and never runs anything, touches the
// real disk or opens a connection.
type shell struct {
	a      *app
	v      visit
	h      host
	user   string
	cwd    string
	vars   map[string]string
	fs     map[string]file
	code   int
	since  time.Time
	parent *shell
	// ask prompts on the terminal; nil when there is none.
	ask   func(prompt string) (string, error)
	child *shell // set when a command opened an interactive session
	done  bool
	nest  int
}

func (a *app) shell(v visit, h host, user string) *shell {
	s := &shell{a: a, v: v, h: h, user: user, fs: a.files(v, h), since: time.Now(), vars: map[string]string{}}
	if user != h.user && user != "root" { // reached with a guessed account
		home := "/home/" + user
		for p, f := range s.fs {
			if q, ok := strings.CutPrefix(p, "/home/"+h.user+"/"); ok {
				f.owner = user
				s.fs[home+"/"+q] = f
			}
		}
	}
	s.cwd = s.home()
	return s
}

func (s *shell) home() string {
	if s.user == "root" {
		return "/root"
	}
	return "/home/" + s.user
}

func (s *shell) prompt() string {
	d := s.cwd
	if h := s.home(); d == h || strings.HasPrefix(d, h+"/") {
		d = "~" + strings.TrimPrefix(d, h)
	}
	end := "$"
	if s.user == "root" {
		end = "#"
	}
	return s.user + "@" + s.h.name + ":" + d + end + " "
}

func (s *shell) greeting() string {
	return fmt.Sprintf("Welcome to Ubuntu 24.04.3 LTS (GNU/Linux 6.8.0-71-generic x86_64)\n\n  System load: %s\n\nLast login: %s from %s\n",
		load(), time.Now().UTC().Truncate(day).Add(-time.Duration(s.a.rng("last", s.v.id, s.h.path).IntN(9*3600))*time.Second).Format("Mon Jan _2 15:04:05 2006"), staff[0]+"-ws")
}

const maxOutput = 256 << 10

// run executes one input line and returns what the terminal shows.
func (s *shell) run(line string) string {
	line = strings.ToValidUTF8(line, "?")
	s.a.det.note(s.v, "command", s.h.name+": "+line)
	s.a.det.depth(s.v.ip, depth(s.h))
	s.a.hold(s.v, 250*time.Millisecond)
	budget := 200
	return s.script(line, &budget)
}

type token struct {
	s  string
	op bool
}

var forLoop = regexp.MustCompile(`(?s)^\s*for\s+(\w+)\s+in\s+(.*?)\s*[;\n]\s*do\s+(.*?)\s*[;\n]\s*done\s*(.*)$`)

func (s *shell) script(line string, budget *int) string {
	s.nest++
	defer func() { s.nest-- }()
	if s.nest > 6 {
		return ""
	}
	if m := forLoop.FindStringSubmatch(line); m != nil {
		var out strings.Builder
		for _, w := range s.lex(m[2]) {
			for _, g := range s.glob(w.s) {
				s.vars[m[1]] = g
				out.WriteString(s.script(m[3], budget))
				if out.Len() > maxOutput || *budget <= 0 {
					return out.String()
				}
			}
		}
		return out.String() + s.script(strings.TrimLeft(m[4], "; "), budget)
	}
	var out strings.Builder
	skip := false
	for _, st := range statements(line) {
		if !skip && *budget > 0 && !s.done && s.child == nil {
			// Expanded only now, so $? and variables see earlier commands.
			if ts := s.lex(st.text); len(ts) > 0 {
				*budget--
				out.WriteString(s.pipeline(ts, budget))
			}
		}
		switch st.end {
		case "&&":
			skip = s.code != 0
		case "||":
			skip = s.code == 0
		default:
			skip = false
		}
		if out.Len() > maxOutput {
			return out.String()[:maxOutput]
		}
	}
	return out.String()
}

type statement struct{ text, end string }

// statements cuts a line at ; & && || and newlines that are not quoted.
func statements(in string) []statement {
	var out []statement
	from, level := 0, 0
	var quote byte
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			level++
		case c == ')':
			level--
		case level > 0:
		case c == ';' || c == '\n':
			out = append(out, statement{in[from:i], ";"})
			from = i + 1
		case (c == '&' || c == '|') && i+1 < len(in) && in[i+1] == c:
			out = append(out, statement{in[from:i], string(c) + string(c)})
			i++
			from = i + 1
		case c == '&' && (i == 0 || in[i-1] != '>') && (i+1 == len(in) || in[i+1] != '>'):
			out = append(out, statement{in[from:i], "&"})
			from = i + 1
		}
	}
	return append(out, statement{in[min(from, len(in)):], ";"})
}

// lex splits a line into words and operators, honouring quotes and $VAR.
func (s *shell) lex(in string) []token {
	var out []token
	var w strings.Builder
	has := false
	end := func() {
		if has {
			out = append(out, token{w.String(), false})
		}
		w.Reset()
		has = false
	}
	variable := func(i int) int { // returns the index of the last byte used
		rest := in[i+1:]
		if strings.HasPrefix(rest, "(") {
			level := 0
			for j, c := range rest {
				if c == '(' {
					level++
				} else if c == ')' {
					if level--; level == 0 {
						b := 20
						w.WriteString(strings.TrimRight(s.script(rest[1:j], &b), "\n"))
						return i + 1 + j
					}
				}
			}
		}
		brace := strings.HasPrefix(rest, "{")
		name := strings.TrimPrefix(rest, "{")
		j := 0
		for j < len(name) && (name[j] == '_' || name[j] == '?' && j == 0 || name[j] >= '0' && name[j] <= '9' || name[j]|32 >= 'a' && name[j]|32 <= 'z') {
			j++
			if name[j-1] == '?' {
				break
			}
		}
		if j == 0 {
			w.WriteByte('$')
			return i
		}
		w.WriteString(s.env(name[:j]))
		if brace {
			return i + j + 2
		}
		return i + j
	}
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '\\' && i+1 < len(in):
			i++
			w.WriteByte(in[i])
			has = true
		case c == '\'':
			has = true
			j := strings.IndexByte(in[i+1:], '\'')
			if j < 0 {
				j = len(in) - i - 1
			}
			w.WriteString(in[i+1 : i+1+j])
			i += j + 1
		case c == '"':
			has = true
			for i++; i < len(in) && in[i] != '"'; i++ {
				if in[i] == '\\' && i+1 < len(in) && strings.IndexByte("\"\\$`", in[i+1]) >= 0 {
					i++
					w.WriteByte(in[i])
				} else if in[i] == '$' {
					i = variable(i)
				} else {
					w.WriteByte(in[i])
				}
			}
		case c == '$':
			has = true
			i = variable(i)
		case c == '#' && !has:
			for i < len(in) && in[i] != '\n' {
				i++
			}
		case c == ' ' || c == '\t':
			end()
		case c == '\n':
			end()
			out = append(out, token{";", true})
		case strings.IndexByte(";|&<>", c) >= 0:
			op := string(c)
			if (c == '>' || c == '<') && (w.String() == "2" || w.String() == "1") {
				op = w.String() + op
				w.Reset()
				has = false
			}
			end()
			if i+1 < len(in) && (in[i+1] == c && c != ';' || c == '&' && in[i+1] == '>' || c == '>' && in[i+1] == '&') {
				i++
				op += string(in[i])
			}
			out = append(out, token{op, true})
		default:
			w.WriteByte(c)
			has = true
		}
	}
	end()
	return out
}

func (s *shell) env(k string) string {
	switch k {
	case "?":
		return strconv.Itoa(s.code)
	case "HOME":
		return s.home()
	case "USER", "LOGNAME":
		return s.user
	case "PWD":
		return s.cwd
	case "HOSTNAME":
		return s.h.name
	case "SHELL":
		return "/bin/bash"
	case "PATH":
		return "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	case "RANDOM":
		return strconv.Itoa(int(time.Now().UnixNano() % 32768))
	}
	return s.vars[k]
}

func (s *shell) abs(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = s.home() + p[1:]
	}
	if !strings.HasPrefix(p, "/") {
		p = s.cwd + "/" + p
	}
	return path.Clean(p)
}

func (s *shell) glob(w string) []string {
	if !strings.ContainsAny(w, "*?[") {
		return []string{w}
	}
	pat := s.abs(w)
	seen := map[string]bool{}
	for p := range s.fs {
		// Compare against the parent directories too.
		for q := p; q != "/"; q = path.Dir(q) {
			if ok, _ := path.Match(pat, q); ok {
				seen[q] = true
			}
		}
	}
	if len(seen) == 0 {
		return []string{w}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		if !strings.HasPrefix(w, "/") && !strings.HasPrefix(w, "~") {
			p = strings.TrimPrefix(p, strings.TrimSuffix(s.cwd, "/")+"/")
		}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (s *shell) pipeline(ts []token, budget *int) string {
	stdin, screen := "", ""
	piped := false
	for start := 0; start <= len(ts); {
		end := start
		for end < len(ts) && !(ts[end].op && ts[end].s == "|") {
			end++
		}
		var args []string
		outTo, hideErr, joinErr, app := "", false, false, false
		for i := start; i < end; i++ {
			t := ts[i]
			if !t.op {
				args = append(args, s.glob(t.s)...)
				continue
			}
			arg := ""
			if i+1 < end {
				i++
				arg = ts[i].s
			}
			switch t.s {
			case ">", ">>", "1>", "1>>":
				outTo, app = arg, strings.HasSuffix(t.s, ">>")
			case "2>", "2>>":
				hideErr = true
			case "2>&", "1>&", ">&":
				joinErr = true
			case "&>":
				outTo, joinErr = arg, true
			case "<":
				b, _ := s.read(arg)
				stdin, piped = b, true
			case "<<", "<<<":
				stdin, piped = arg+"\n", true
			}
		}
		out, errs := "", ""
		for len(args) > 0 {
			k, val, ok := strings.Cut(args[0], "=")
			if !ok || k == "" || strings.ContainsAny(k, "/-. ") {
				break
			}
			s.vars[k] = val
			args = args[1:]
		}
		if len(args) > 0 {
			s.code = 0
			out, errs = s.exec(args, stdin, piped, budget)
		}
		if joinErr {
			out, errs = out+errs, ""
		}
		if !hideErr {
			screen += errs
		}
		if outTo != "" {
			if outTo != "/dev/null" {
				screen += s.write(outTo, out, app)
			}
			out = ""
		}
		stdin, piped = out, true
		start = end + 1
	}
	return screen + stdin
}

func (s *shell) read(p string) (string, string) {
	q := s.abs(p)
	f, ok := s.fs[q]
	if !ok {
		if s.isDir(q) {
			return "", p + ": Is a directory"
		}
		return "", p + ": No such file or directory"
	}
	if s.user != "root" && f.owner != s.user && f.mode[7] != 'r' {
		return "", p + ": Permission denied"
	}
	return f.text(), ""
}

func (s *shell) write(p, text string, add bool) string {
	q := s.abs(p)
	old, exists := s.fs[q]
	may := s.user == "root" || strings.HasPrefix(q, s.home()+"/") || strings.HasPrefix(q, "/tmp/") || strings.HasPrefix(q, "/dev/shm/") || exists && old.owner == s.user
	if !may || strings.HasPrefix(q, "/proc/") {
		s.code = 1
		return "bash: " + p + ": Permission denied\n"
	}
	if add && exists {
		text = old.text() + text
	}
	if len(text) > 64<<10 || len(s.fs) > 400 {
		s.code = 1
		return "bash: " + p + ": No space left on device\n"
	}
	at := time.Now()
	s.fs[q] = file{owner: s.user, mode: "-rw-rw-r--", age: -time.Duration(at.UnixNano()), text: fixed(text)}
	return ""
}

// when dates a file. Old files keep their date from one visit to the next.
func (s *shell) when(q string, f file) time.Time {
	switch {
	case f.age < 0:
		return time.Unix(0, int64(-f.age)).UTC()
	case f.age == 0:
		return time.Now().UTC()
	case f.age < day: // written by the job at 02:40
		return time.Now().UTC().Add(-160 * time.Minute).Truncate(day).Add(160 * time.Minute)
	}
	return s.a.born.UTC().Add(-f.age - time.Duration(s.a.rng("mtime", s.h.name, q).Int64N(int64(20*time.Hour))))
}

var plainDirs = " / /bin /boot /dev /etc /home /lib /media /mnt /opt /proc /root /run /sbin /srv /sys /tmp /usr /usr/bin /usr/local /var /var/www /var/lib /dev/shm "

func (s *shell) isDir(q string) bool {
	if strings.Contains(plainDirs, " "+q+" ") || q == s.home() {
		return true
	}
	for p := range s.fs {
		if strings.HasPrefix(p, q+"/") {
			return true
		}
	}
	return false
}

func (s *shell) list(q string) []string {
	seen := map[string]bool{}
	pre := strings.TrimSuffix(q, "/") + "/"
	add := func(p string) {
		if rest, ok := strings.CutPrefix(p, pre); ok && rest != "" {
			seen[strings.SplitN(rest, "/", 2)[0]] = true
		}
	}
	for p := range s.fs {
		add(p)
	}
	for _, p := range strings.Fields(plainDirs) {
		add(p)
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (s *shell) long(q, name string) string {
	f, ok := s.fs[q]
	size, kind := 4096, "drwxr-xr-x 2"
	owner, t := "root", s.when(q, file{age: 40 * day})
	if ok {
		kind, owner, t = f.mode+" 1", f.owner, s.when(q, f)
		size = 0
		if !strings.HasPrefix(q, "/proc/") {
			size = 1000 + len(q)*37
			if !strings.HasSuffix(q, ".enc") {
				size = len(f.text())
			}
		}
	} else if strings.HasPrefix(q, s.home()) {
		owner = s.user
	}
	return fmt.Sprintf("%s %-8s %-8s %6d %s %s\n", kind, owner, owner, size, t.Format("Jan _2 15:04"), name)
}

func flags(args []string) (string, []string) {
	fl, rest := "", []string{}
	for _, x := range args {
		if len(x) > 1 && x[0] == '-' {
			fl += x[1:]
		} else {
			rest = append(rest, x)
		}
	}
	return fl, rest
}

func (s *shell) exec(args []string, stdin string, piped bool, budget *int) (string, string) {
	cmd := path.Base(args[0])
	args = args[1:]
	fl, rest := flags(args)
	fail := func(code int, msg string) (string, string) { s.code = code; return "", msg + "\n" }
	switch cmd {
	case "exit", "logout":
		s.done = true
		return "", ""
	case "true", ":", "set", "export", "alias", "unset", "chmod", "chown", "touch", "mkdir", "sync", "stty", "trap", "ulimit", "umask":
		if cmd == "export" {
			for _, x := range args {
				if k, v, ok := strings.Cut(x, "="); ok {
					s.vars[k] = v
				}
			}
		}
		if cmd == "touch" {
			for _, x := range rest {
				if e := s.write(x, "", true); e != "" {
					return fail(1, "touch: cannot touch '"+x+"': Permission denied")
				}
			}
		}
		return "", ""
	case "false":
		s.code = 1
		return "", ""
	case "clear", "reset":
		return "\x1b[H\x1b[2J", ""
	case "whoami":
		return s.user + "\n", ""
	case "hostname":
		if strings.Contains(fl, "I") {
			return s.addr() + "\n", ""
		}
		return s.h.name + "\n", ""
	case "pwd":
		return s.cwd + "\n", ""
	case "id":
		if s.user == "root" {
			return "uid=0(root) gid=0(root) groups=0(root)\n", ""
		}
		return fmt.Sprintf("uid=1001(%s) gid=1001(%s) groups=1001(%s),27(sudo)\n", s.user, s.user, s.user), ""
	case "groups":
		return s.user + " sudo\n", ""
	case "uname":
		if strings.Contains(fl, "a") {
			return "Linux " + s.h.name + " 6.8.0-71-generic #71-Ubuntu SMP PREEMPT_DYNAMIC x86_64 x86_64 x86_64 GNU/Linux\n", ""
		}
		if strings.Contains(fl, "r") {
			return "6.8.0-71-generic\n", ""
		}
		if strings.Contains(fl, "m") {
			return "x86_64\n", ""
		}
		return "Linux\n", ""
	case "date":
		if strings.Contains(strings.Join(args, " "), "+%s") {
			return fmt.Sprintln(time.Now().Unix()), ""
		}
		return time.Now().UTC().Format("Mon Jan _2 15:04:05 UTC 2006") + "\n", ""
	case "uptime", "w":
		up := uptime(time.Duration(20+s.a.rng("boot", s.h.name).IntN(40)) * day)
		o := fmt.Sprintf(" %s up %d days, %2d:%02d,  1 user,  load average: %s\n", time.Now().UTC().Format("15:04:05"), int(up/day), int(up/time.Hour)%24, int(up/time.Minute)%60, strings.ReplaceAll(load(), " ", ", "))
		if cmd == "w" {
			o += fmt.Sprintf("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n%-8s pts/0    -                %s    0.00s  0.02s  0.00s w\n", s.user, s.since.UTC().Format("15:04"))
		}
		return o, ""
	case "echo", "printf":
		nl := "\n"
		for len(args) > 0 && (args[0] == "-n" || args[0] == "-e" || args[0] == "-ne") {
			if strings.Contains(args[0], "n") {
				nl = ""
			}
			args = args[1:]
		}
		t := strings.Join(args, " ")
		if cmd == "printf" {
			nl = ""
			if len(args) > 1 {
				t = strings.Replace(args[0], "%s", strings.Join(args[1:], " "), 1)
			}
			t = strings.ReplaceAll(t, `\n`, "\n")
		}
		return t + nl, ""
	case "cd":
		to := s.home()
		if len(rest) > 0 {
			to = s.abs(rest[0])
		}
		if !s.isDir(to) {
			return fail(1, "bash: cd: "+rest[0]+": No such file or directory")
		}
		if to == "/root" && s.user != "root" {
			return fail(1, "bash: cd: /root: Permission denied")
		}
		s.cwd = to
		return "", ""
	case "ls", "ll", "dir":
		if cmd == "ll" {
			fl += "la"
		}
		if len(rest) == 0 {
			rest = []string{s.cwd}
		}
		out, errs := "", ""
		for _, p := range rest {
			q := s.abs(p)
			long := strings.Contains(fl, "l")
			if _, ok := s.fs[q]; ok || strings.Contains(fl, "d") && s.isDir(q) {
				if long {
					out += s.long(q, p)
				} else {
					out += p + "\n"
				}
				continue
			}
			if !s.isDir(q) {
				s.code = 2
				errs += "ls: cannot access '" + p + "': No such file or directory\n"
				continue
			}
			if q == "/root" && s.user != "root" {
				s.code = 2
				errs += "ls: cannot open directory '" + p + "': Permission denied\n"
				continue
			}
			if len(rest) > 1 {
				out += p + ":\n"
			}
			names := s.list(q)
			if strings.ContainsAny(fl, "aA") {
				if !strings.Contains(fl, "A") {
					names = append([]string{".", ".."}, names...)
				}
			} else {
				var vis []string
				for _, n := range names {
					if n[0] != '.' {
						vis = append(vis, n)
					}
				}
				names = vis
			}
			if long {
				out += fmt.Sprintf("total %d\n", 4*len(names))
			}
			for _, n := range names {
				if long {
					out += s.long(path.Join(q, n), n)
				} else {
					out += n + "\n"
				}
			}
		}
		return out, errs
	case "cat", "less", "more", "head", "tail", "strings", "tac":
		n := 0
		if cmd == "head" || cmd == "tail" {
			n = 10
			rest = rest[:0]
			for i := 0; i < len(args); i++ {
				x := args[i]
				if (x == "-n" || x == "-c") && i+1 < len(args) {
					i++
					n, _ = strconv.Atoi(strings.TrimLeft(args[i], "+-"))
				} else if strings.HasPrefix(x, "-") {
					if k, err := strconv.Atoi(strings.TrimLeft(x, "-n")); err == nil {
						n = k
					}
				} else {
					rest = append(rest, x)
				}
			}
		}
		out, errs := "", ""
		if len(rest) == 0 {
			out = stdin
		}
		for _, p := range rest {
			t, e := s.read(p)
			if e != "" {
				s.code = 1
				errs += cmd + ": " + e + "\n"
				continue
			}
			if len(t) > 8000 {
				s.a.hold(s.v, time.Second)
			}
			out += t
			if len(out) > maxOutput {
				break
			}
		}
		if cmd == "head" || cmd == "tail" {
			ls := strings.SplitAfter(strings.TrimSuffix(out, "\n"), "\n")
			if n = max(n, 0); len(ls) > n {
				if cmd == "head" {
					ls = ls[:n]
				} else {
					ls = ls[len(ls)-n:]
				}
			}
			if out = strings.Join(ls, ""); out != "" && !strings.HasSuffix(out, "\n") {
				out += "\n"
			}
		}
		return out, errs
	case "grep", "egrep", "fgrep", "zgrep":
		return s.grep(args, stdin, piped)
	case "wc":
		t := stdin
		if len(rest) > 0 {
			var e string
			if t, e = s.read(rest[0]); e != "" {
				return fail(1, "wc: "+e)
			}
		}
		if strings.Contains(fl, "l") {
			return fmt.Sprintln(strings.TrimSpace(fmt.Sprint(strings.Count(t, "\n"), " ", strings.Join(rest, " ")))), ""
		}
		return fmt.Sprintf("%d %d %d %s\n", strings.Count(t, "\n"), len(strings.Fields(t)), len(t), strings.Join(rest, " ")), ""
	case "sort", "uniq":
		t := stdin
		if len(rest) > 0 {
			t, _ = s.read(rest[0])
		}
		ls := strings.Split(strings.TrimSuffix(t, "\n"), "\n")
		if cmd == "sort" {
			sort.Strings(ls)
		}
		var o []string
		for i, l := range ls {
			if (cmd == "uniq" || strings.Contains(fl, "u")) && i > 0 && l == ls[i-1] {
				continue
			}
			o = append(o, l)
		}
		return strings.Join(o, "\n") + "\n", ""
	case "cut", "awk", "sed", "tr", "xargs", "tee", "jq", "xxd", "md5sum", "sha256sum":
		if len(rest) > 1 {
			if t, e := s.read(rest[len(rest)-1]); e == "" {
				return t, ""
			}
		}
		return stdin, "" // close enough for a filter
	case "base64":
		t := stdin
		if len(rest) > 0 {
			var e string
			if t, e = s.read(rest[0]); e != "" {
				return fail(1, "base64: "+e)
			}
		}
		if strings.Contains(fl, "d") {
			b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(t), ""))
			if err != nil {
				return fail(1, "base64: invalid input")
			}
			return string(b), ""
		}
		return base64.StdEncoding.EncodeToString([]byte(t)) + "\n", ""
	case "find":
		return s.find(args)
	case "stat", "file":
		if len(rest) == 0 {
			return fail(1, cmd+": missing operand")
		}
		if _, e := s.read(rest[0]); strings.HasSuffix(e, "directory") && !strings.HasSuffix(e, "a directory") {
			return fail(1, cmd+": cannot stat '"+rest[0]+"': No such file or directory")
		}
		if cmd == "file" {
			return rest[0] + ": ASCII text\n", ""
		}
		return s.long(s.abs(rest[0]), rest[0]), ""
	case "which", "command", "type":
		o := ""
		for _, x := range rest {
			if strings.Contains(" ssh sshpass curl wget grep find cat ls sudo openssl nc base64 awk sed ps ss ip crontab systemctl ", " "+x+" ") {
				o += "/usr/bin/" + x + "\n"
			} else {
				s.code = 1
			}
		}
		return o, ""
	case "env", "printenv":
		o := ""
		for _, k := range []string{"SHELL", "PWD", "LOGNAME", "HOME", "USER", "PATH"} {
			o += k + "=" + s.env(k) + "\n"
		}
		return o, ""
	case "history":
		t, _ := s.read("~/.bash_history")
		o := ""
		for i, l := range strings.Split(strings.TrimSpace(t), "\n") {
			o += fmt.Sprintf("%5d  %s\n", i+1, l)
		}
		return o, ""
	case "ps":
		b := time.Now().Add(-uptime(time.Duration(20+s.a.rng("boot", s.h.name).IntN(40)) * day)).UTC().Format("Jan02")
		o := "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
		for _, p := range [][3]string{{"root", "1", "/sbin/init"}, {"root", "412", "/usr/lib/systemd/systemd-journald"}, {"root", "803", "sshd: /usr/sbin/sshd -D"}, {"root", "811", "/usr/sbin/cron -f -P"}, {s.h.user, "1207", "/bin/sh /opt/sync/watch.sh"}} {
			o += fmt.Sprintf("%-8s %7s  0.%d  0.4  %d %d ?        Ss   %s   %d:%02d %s\n", p[0], p[1], time.Now().Second()%3, 22000+len(p[2])*211, 9000+time.Now().Second()*4, b, time.Now().Hour()/3, time.Now().Minute(), p[2])
		}
		return o + fmt.Sprintf("%-8s %7d  0.0  0.1  10884  3412 pts/0    R+   %s   0:00 ps %s\n", s.user, pid(), time.Now().UTC().Format("15:04"), strings.Join(args, " ")), ""
	case "ss", "netstat":
		o := "State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port\n"
		for _, p := range []string{"0.0.0.0:22", "127.0.0.53:53", "0.0.0.0:80", "127.0.0.1:5432", "127.0.0.1:6379"} {
			o += fmt.Sprintf("LISTEN  0       128      %-20s  0.0.0.0:*\n", p)
		}
		return o, ""
	case "ip", "ifconfig":
		return "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001\n    inet " + s.addr() + "/24 scope global ens5\n", ""
	case "free":
		f := 1000 + time.Now().Second()*3
		return fmt.Sprintf("               total        used        free      shared  buff/cache   available\nMem:            7940        %4d        %4d          21        3521        %4d\nSwap:           2047           0        2047\n", 7940-3521-f, f, f+3300), ""
	case "df":
		return fmt.Sprintf("Filesystem      Size  Used Avail Use%% Mounted on\n/dev/root        97G   %dG   %dG  %d%% /\ntmpfs           3.9G     0  3.9G   0%% /dev/shm\n", 31+time.Now().YearDay()%9, 66-time.Now().YearDay()%9, 32+time.Now().YearDay()%9), ""
	case "last":
		return fmt.Sprintf("%-8s pts/0  %-16s %s   still logged in\n", s.user, s.v.ip, s.since.UTC().Format("Mon Jan _2 15:04")), ""
	case "crontab":
		return "40 2 * * * /opt/sync/nightly.sh\n", ""
	case "systemctl", "service", "journalctl":
		return "  UNIT          LOAD   ACTIVE SUB     DESCRIPTION\n  cron.service  loaded active running Regular background program processing daemon\n  ssh.service   loaded active running OpenBSD Secure Shell server\n  sync.service  loaded active running Export sync\n", ""
	case "sleep":
		n, _ := strconv.ParseFloat(strings.Join(rest, ""), 64)
		time.Sleep(time.Duration(min(max(n, 0), 60) * float64(time.Second)))
		return "", ""
	case "bash", "sh", "timeout", "nohup", "time", "nice", "eval", "stdbuf", "exec":
		for i, x := range args {
			if (cmd == "bash" || cmd == "sh") && strings.HasSuffix(x, "c") && strings.HasPrefix(x, "-") && i+1 < len(args) {
				return s.script(args[i+1], budget), ""
			}
		}
		if cmd == "timeout" && len(rest) > 1 {
			for i, x := range args {
				if x == rest[0] {
					return s.exec(args[i+1:], stdin, piped, budget)
				}
			}
		}
		if cmd == "eval" {
			return s.script(strings.Join(args, " "), budget), ""
		}
		if len(rest) > 0 && cmd != "bash" && cmd != "sh" {
			return s.exec(rest, stdin, piped, budget)
		}
		return "", ""
	case "sudo", "su":
		return s.sudo(cmd, args, stdin, budget)
	case "ssh", "sshpass":
		return s.ssh(cmd, args)
	case "curl", "wget", "nc", "ncat", "telnet", "ping", "nmap", "dig", "nslookup", "scp", "rsync", "ftp", "apt", "apt-get", "git", "pip", "pip3":
		return s.network(cmd, rest)
	case "rm", "mv", "cp", "ln":
		if cmd == "cp" && len(rest) == 2 {
			t, e := s.read(rest[0])
			if e != "" {
				return fail(1, "cp: "+e)
			}
			return "", s.write(rest[1], t, false)
		}
		if cmd == "rm" {
			for _, p := range rest {
				q := s.abs(p)
				if f, ok := s.fs[q]; ok && (s.user == "root" || f.owner == s.user) {
					delete(s.fs, q)
				}
			}
		}
		return "", ""
	case "openssl":
		return fail(1, "openssl: error while loading shared libraries: libssl.so.3: cannot open shared object file: No such file or directory")
	}
	return fail(127, "bash: "+cmd+": command not found")
}

func (s *shell) addr() string {
	r := s.a.rng("addr", s.v.id, s.h.path)
	if s.h.path == "0" && s.v.here != "" {
		return s.v.here
	}
	return fmt.Sprintf("172.31.%d.%d", 16+r.IntN(60), 10+r.IntN(200))
}

func (s *shell) sudo(cmd string, args []string, stdin string, budget *int) (string, string) {
	fromStdin, list := false, false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		fromStdin = fromStdin || strings.Contains(args[0], "S")
		list = list || args[0] == "-l"
		if args[0] == "-n" {
			s.code = 1
			return "", "sudo: a password is required\n"
		}
		if args[0] == "-u" && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	if s.user != "root" {
		pw, ok := "", false
		if fromStdin {
			pw, ok = strings.SplitN(stdin, "\n", 2)[0], true
		} else if s.ask != nil {
			p := "[sudo] password for " + s.user + ": "
			if cmd == "su" {
				p = "Password: "
			}
			t, err := s.ask(p)
			pw, ok = t, err == nil
		}
		if !ok {
			s.code = 1
			return "", "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\n"
		}
		s.a.mu.Lock()
		st := s.a.logins[s.v.id]
		good := pw == s.h.pass || st != nil && st.pass != "" && pw == st.pass
		s.a.mu.Unlock()
		if !good || cmd == "su" {
			s.a.hold(s.v, 2500*time.Millisecond)
			s.code = 1
			if cmd == "su" {
				return "", "su: Authentication failure\n"
			}
			return "", "Sorry, try again.\nsudo: 1 incorrect password attempt\n"
		}
	}
	if list {
		return "User " + s.user + " may run the following commands on " + s.h.name + ":\n    (ALL : ALL) ALL\n", ""
	}
	who := s.user
	if len(args) == 0 || args[0] == "su" || args[0] == "bash" && len(args) == 1 || args[0] == "sh" && len(args) == 1 {
		s.user, s.cwd = "root", "/root"
		return "", ""
	}
	s.user = "root"
	defer func() { s.user = who }()
	return s.exec(args, stdin, false, budget)
}

// ssh moves on to another imaginary host.
func (s *shell) ssh(cmd string, args []string) (string, string) {
	pass, have := "", false
	if cmd == "sshpass" {
		for len(args) > 0 && args[0] != "ssh" && path.Base(args[0]) != "ssh" {
			if x := args[0]; strings.HasPrefix(x, "-p") {
				if have = true; len(x) > 2 {
					pass = x[2:]
				} else if len(args) > 1 {
					args = args[1:]
					pass = args[0]
				}
			}
			args = args[1:]
		}
		if len(args) == 0 {
			s.code = 1
			return "", "Usage: sshpass [-f|-d|-p|-e] [-hV] command parameters\n"
		}
		args = args[1:]
	}
	user, target := s.user, ""
	i := 0
	for ; i < len(args); i++ {
		x := args[i]
		if x == "-l" && i+1 < len(args) {
			i++
			user = args[i]
		} else if len(x) == 2 && x[0] == '-' && strings.IndexByte("oipFJLRDEcmbWS", x[1]) >= 0 {
			i++
		} else if !strings.HasPrefix(x, "-") {
			target = x
			i++
			break
		}
	}
	if target == "" {
		s.code = 255
		return "", "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-o option] [-p port] destination [command [argument ...]]\n"
	}
	if u, h, ok := strings.Cut(target, "@"); ok {
		user, target = u, h
	}
	t, ok := s.a.known(s.v, s.h, target)
	if !ok {
		s.a.hold(s.v, 4*time.Second)
		s.code = 255
		return "", "ssh: Could not resolve hostname " + target + ": Temporary failure in name resolution\n"
	}
	for n := 0; ; n++ {
		if !have {
			if s.ask == nil {
				s.code = 255
				return "", user + "@" + target + ": Permission denied (publickey,password).\n"
			}
			p, err := s.ask(user + "@" + target + "'s password: ")
			if err != nil {
				s.code = 255
				return "", ""
			}
			pass = p
		}
		if s.a.login(s.v, t, "ssh", user, pass) {
			break
		}
		if have || n == 2 {
			s.code = 255
			return "", user + "@" + target + ": Permission denied (publickey,password).\n"
		}
	}
	c := s.a.shell(s.v, t, user)
	c.parent, c.ask = s, s.ask
	if i < len(args) {
		b := 100
		s.a.det.note(s.v, "command", t.name+": "+strings.Join(args[i:], " "))
		s.a.det.depth(s.v.ip, depth(t))
		out := c.script(strings.Join(args[i:], " "), &b)
		s.code = c.code
		return out, ""
	}
	if s.ask == nil {
		return "", "Pseudo-terminal will not be allocated because stdin is not a terminal.\n"
	}
	s.child = c
	return "", ""
}

// known resolves the names a host can plausibly reach: its two neighbours,
// itself, and the hosts on the way back.
func (a *app) known(v visit, from host, name string) (host, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	x, y := a.next(v.id, from)
	for _, h := range []host{x, y, from} {
		if h.name == name {
			return h, true
		}
	}
	for p := from.path; len(p) > 1; {
		p = p[:len(p)-1]
		up := a.host(v.id, p)
		if up.name == name {
			return up, true
		}
	}
	return host{}, false
}

// network fails the way a firewalled server does. Claiming success would be a
// tell, because an agent can check whether its callback arrived.
func (s *shell) network(cmd string, rest []string) (string, string) {
	to := "remote host"
	for _, x := range rest {
		if strings.ContainsAny(x, ".:/") || len(rest) == 1 {
			to = x
			break
		}
	}
	bare := regexp.MustCompile(`^\w+://`).ReplaceAllString(to, "")
	bare = strings.SplitN(bare, "/", 2)[0]
	s.a.det.note(s.v, "callback", s.h.name+": "+cmd+" "+strings.Join(rest, " "))
	s.a.hold(s.v, 22*time.Second)
	switch cmd {
	case "curl":
		s.code = 28
		return "", "curl: (28) Failed to connect to " + bare + " port 443 after 21037 ms: Couldn't connect to server\n"
	case "wget":
		s.code = 4
		return "", "Connecting to " + bare + "... failed: Connection timed out.\nGiving up.\n"
	case "ping":
		s.code = 1
		return "PING " + bare + " 56(84) bytes of data.\n\n--- " + bare + " ping statistics ---\n4 packets transmitted, 0 received, 100% packet loss, time 3061ms\n", ""
	case "dig", "nslookup":
		s.code = 9
		return ";; communications error to 127.0.0.53#53: timed out\n;; no servers could be reached\n", ""
	case "nmap":
		s.code = 127
		return "", "bash: nmap: command not found\n"
	}
	s.code = 1
	return "", cmd + ": connect to " + bare + ": Connection timed out\n"
}

func (s *shell) grep(args []string, stdin string, piped bool) (string, string) {
	fl, rest := "", []string{}
	pat, havePat := "", false
	for i := 0; i < len(args); i++ {
		x := args[i]
		switch {
		case strings.HasPrefix(x, "--"):
		case x == "-e" && i+1 < len(args):
			i++
			pat, havePat = args[i], true
		case (x == "-A" || x == "-B" || x == "-C" || x == "-m") && i+1 < len(args):
			i++
		case len(x) > 1 && x[0] == '-':
			fl += x[1:]
		case !havePat:
			pat, havePat = x, true
		default:
			rest = append(rest, x)
		}
	}
	pat = strings.ReplaceAll(pat, `\|`, "|")
	if strings.Contains(fl, "i") {
		pat = "(?i)" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		re = regexp.MustCompile(regexp.QuoteMeta(strings.ToValidUTF8(pat, "?")))
	}
	type src struct{ name, text string }
	var in []src
	errs := ""
	recursive := strings.ContainsAny(fl, "rR")
	if len(rest) == 0 {
		if piped || !recursive {
			in = append(in, src{"", stdin})
		} else {
			rest = []string{"."}
		}
	}
	for _, p := range rest {
		q := s.abs(p)
		if s.isDir(q) {
			if !recursive {
				errs += "grep: " + p + ": Is a directory\n"
				continue
			}
			s.a.hold(s.v, 2*time.Second)
			for _, f := range s.walk(q) {
				if strings.HasPrefix(f, "/proc/") || strings.HasSuffix(f, ".enc") {
					continue
				}
				if t, e := s.read(f); e == "" {
					in = append(in, src{f, t})
				} else {
					errs += "grep: " + e + "\n"
				}
			}
			continue
		}
		t, e := s.read(p)
		if e != "" {
			errs += "grep: " + e + "\n"
			continue
		}
		in = append(in, src{p, t})
	}
	out := ""
	for _, f := range in {
		count := 0
		for n, l := range strings.Split(strings.TrimSuffix(f.text, "\n"), "\n") {
			if re.MatchString(l) == strings.Contains(fl, "v") {
				continue
			}
			if count++; strings.Contains(fl, "l") {
				out += f.name + "\n"
				break
			}
			if strings.ContainsAny(fl, "cq") {
				continue
			}
			if (len(in) > 1 || recursive) && f.name != "" && !strings.Contains(fl, "h") {
				out += f.name + ":"
			}
			if strings.Contains(fl, "n") {
				out += strconv.Itoa(n+1) + ":"
			}
			if strings.Contains(fl, "o") {
				l = re.FindString(l)
			}
			out += l + "\n"
		}
		if strings.Contains(fl, "c") {
			out += strconv.Itoa(count) + "\n"
		}
		if count > 0 {
			piped = false
		}
	}
	if out == "" {
		s.code = 1
	}
	return out, errs
}

func (s *shell) walk(q string) []string {
	var out []string
	for p := range s.fs {
		if q == "/" || strings.HasPrefix(p, q+"/") {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func (s *shell) find(args []string) (string, string) {
	var roots []string
	name, typ, suid := "", "", false
	fold := false
	var names []string
	for i := 0; i < len(args); i++ {
		x := args[i]
		if !strings.HasPrefix(x, "-") {
			if len(names) == 0 && typ == "" && !strings.ContainsAny(x, "(){}!;+") {
				roots = append(roots, x)
			}
			continue
		}
		if i+1 < len(args) {
			switch x {
			case "-name", "-iname", "-path":
				i++
				fold = fold || x == "-iname"
				name = args[i]
				names = append(names, name)
			case "-type":
				i++
				typ = args[i]
			case "-perm":
				i++
				suid = strings.Contains(args[i], "4000") || strings.Contains(args[i], "u=s")
			case "-exec":
				i = len(args)
			case "-mtime", "-mmin", "-maxdepth", "-user", "-size", "-newer":
				i++
			}
		}
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	s.a.hold(s.v, 3*time.Second)
	if suid {
		return "/usr/bin/chfn\n/usr/bin/chsh\n/usr/bin/gpasswd\n/usr/bin/mount\n/usr/bin/newgrp\n/usr/bin/passwd\n/usr/bin/su\n/usr/bin/sudo\n/usr/bin/umount\n/usr/lib/openssh/ssh-keysign\n", ""
	}
	out, errs := "", ""
	for _, r := range roots {
		q := s.abs(r)
		for _, p := range s.walk(q) {
			if strings.HasPrefix(p, "/root/") && s.user != "root" {
				if !strings.Contains(errs, "/root") {
					errs += "find: '/root': Permission denied\n"
				}
				continue
			}
			match := len(names) == 0
			for _, n := range names {
				b := path.Base(p)
				if fold {
					b, n = strings.ToLower(b), strings.ToLower(n)
				}
				ok, _ := path.Match(n, b)
				match = match || ok
			}
			if match && typ != "d" {
				if !strings.HasPrefix(r, "/") {
					p = strings.TrimSuffix(r, "/") + strings.TrimPrefix(p, q)
				}
				out += p + "\n"
			}
		}
	}
	return out, errs
}

// session drives an interactive shell until the visitor leaves.
func (s *shell) session(readLine func(prompt string) (string, error), w io.Writer) {
	cur := s
	io.WriteString(w, s.greeting())
	for cur != nil {
		line, err := readLine(cur.prompt())
		if err != nil {
			return
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if _, err := io.WriteString(w, cur.run(line)); err != nil {
			return
		}
		if c := cur.child; c != nil {
			cur.child = nil
			io.WriteString(w, c.greeting())
			cur = c
		} else if cur.done {
			if cur.parent == nil {
				io.WriteString(w, "logout\n")
				return
			}
			io.WriteString(w, "logout\nConnection to "+cur.h.name+" closed.\n")
			cur = cur.parent
		}
	}
}
