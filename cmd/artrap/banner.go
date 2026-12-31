package main

import (
	_ "embed"
	"math/rand/v2"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
)

//go:embed signatures.txt
var builtinSignatures string

type signature = *syntax.Regexp

// A Linux server should not announce Windows software, malware or a honeypot.
var unlikely = regexp.MustCompile(`(?i)windows|microsoft|win32|win95|winnt|honeypot|trojan|backdoor|virus|netbus|\\0|\\x|dll|exe\b|printer|router`)

// parseSignatures keeps the readable, single-identity banners.
func parseSignatures(text string, all bool) []signature {
	var out []signature
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSuffix(l, "\r") // a checkout on Windows can add these
		if len(l) < 12 || (!all && (unlikely.MatchString(l) || strings.HasPrefix(l, "HTTP") || strings.HasPrefix(l, "SSH") || !strings.HasSuffix(l, `\n`))) {
			continue
		}
		if re, err := syntax.Parse(l, syntax.Perl); err == nil {
			out = append(out, re)
		}
	}
	return out
}

// banner is stable per port. An address whose services change between two
// probes is easy to recognise as fake.
func (a *app) banner(port int) string {
	if len(a.sigs) == 0 {
		return "220 " + a.host("", "0").name + " ready\r\n"
	}
	r := a.rng("banner", strconv.Itoa(port))
	name := a.host("", "0").name
	for i := 0; i < 20; i++ {
		var sb strings.Builder
		expand(&sb, a.sigs[r.IntN(len(a.sigs))], r, name)
		if s := sb.String(); len(s) >= 8 && len(s) < 600 {
			return s
		}
	}
	return "220 " + name + " ready\r\n"
}

func expand(sb *strings.Builder, re *syntax.Regexp, r *rand.Rand, name string) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, c := range re.Rune {
			if c < 256 {
				sb.WriteByte(byte(c))
			} else {
				sb.WriteRune(c)
			}
		}
	case syntax.OpCharClass:
		sb.WriteByte(oneOf(re, r))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		sb.WriteByte(byte('a' + r.IntN(26)))
	case syntax.OpCapture, syntax.OpConcat:
		for _, s := range re.Sub {
			expand(sb, s, r, name)
		}
	case syntax.OpAlternate:
		expand(sb, re.Sub[r.IntN(len(re.Sub))], r, name)
	case syntax.OpQuest:
		if r.IntN(2) == 0 {
			expand(sb, re.Sub[0], r, name)
		}
	case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		sub := re.Sub[0]
		if re.Op != syntax.OpRepeat && sub.Op != syntax.OpLiteral && sub.Op != syntax.OpConcat {
			// Free text: use this host's name, or a version where only digits fit.
			switch {
			case fits(sub, 'a') && (fits(sub, '-') || sub.Op == syntax.OpAnyCharNotNL):
				sb.WriteString(name)
				return
			case fits(sub, '1') && fits(sub, '.') && !fits(sub, 'g'):
				sb.WriteString(strconv.Itoa(1+r.IntN(8)) + "." + strconv.Itoa(r.IntN(20)))
				return
			}
		}
		n := 1 + r.IntN(3)
		if re.Op == syntax.OpRepeat {
			hi := re.Max
			if hi < 0 || hi > re.Min+3 {
				hi = re.Min + 3
			}
			n = re.Min + r.IntN(hi-re.Min+1)
		}
		for ; n > 0 && sb.Len() < 700; n-- {
			expand(sb, sub, r, name)
		}
	}
}

func fits(re *syntax.Regexp, c rune) bool {
	switch re.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	case syntax.OpCapture:
		return fits(re.Sub[0], c)
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			if c >= re.Rune[i] && c <= re.Rune[i+1] {
				return true
			}
		}
	}
	return false
}

func oneOf(re *syntax.Regexp, r *rand.Rand) byte {
	for _, set := range []string{"0123456789", "abcdefghijklmnopqrstuvwxyz", " !\"#$%&'()*+,-./:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`{|}~\r\n\t"} {
		var ok []byte
		for _, c := range set {
			if fits(re, c) {
				ok = append(ok, byte(c))
			}
		}
		if len(ok) > 0 {
			return ok[r.IntN(len(ok))]
		}
	}
	if len(re.Rune) > 0 {
		return byte(re.Rune[0])
	}
	return ' '
}
