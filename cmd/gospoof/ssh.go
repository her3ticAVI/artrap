package main

import (
	"bufio"
	"crypto/ed25519"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const sshVersion = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.14"

func (a *app) hostKey(name string) ssh.Signer {
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(a.mac("hostkey", name)))
	if err != nil {
		panic(err)
	}
	return s
}

func (a *app) serveSSH(conn net.Conn, v visit, h host) {
	user := ""
	cfg := &ssh.ServerConfig{
		MaxAuthTries:  6,
		ServerVersion: sshVersion,
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if a.login(v, h, "ssh", c.User(), string(pw)) {
				user = c.User()
				return nil, nil
			}
			return nil, errors.New("denied")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			a.det.note(v, "login", "ssh key user="+c.User()+" "+ssh.FingerprintSHA256(k))
			return nil, errors.New("denied")
		},
	}
	// OpenSSH's order, as far as the library supports it.
	cfg.KeyExchanges = []string{"mlkem768x25519-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256"}
	cfg.Ciphers = []string{"chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"}
	cfg.MACs = []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512"}
	cfg.AddHostKey(a.hostKey(h.name))

	conn.SetDeadline(time.Now().Add(2 * time.Minute))
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	conn.SetDeadline(time.Now().Add(maxConnLife))
	a.det.flag(v.ip, "logged in to the SSH decoy", 25)
	go func() {
		for r := range reqs {
			if r.WantReply {
				r.Reply(r.Type == "keepalive@openssh.com", nil)
			}
		}
	}()
	var open atomic.Int32
	for nc := range chans {
		if open.Load() >= 10 {
			nc.Reject(ssh.ResourceShortage, "open failed")
			continue
		}
		open.Add(1)
		go func(nc ssh.NewChannel) {
			defer open.Add(-1)
			defer func() {
				if e := recover(); e != nil {
					log.Println("recovered from a bad session:", e)
					sc.Close()
				}
			}()
			switch nc.ChannelType() {
			case "session":
				if ch, in, err := nc.Accept(); err == nil {
					a.sshSession(ch, in, v, h, user)
				}
			case "direct-tcpip":
				a.sshForward(nc, v, h)
			default:
				nc.Reject(ssh.UnknownChannelType, "unknown channel type")
			}
		}(nc)
	}
}

func (a *app) sshSession(ch ssh.Channel, in <-chan *ssh.Request, v visit, h host, user string) {
	defer ch.Close()
	pty := false
	for r := range in {
		switch r.Type {
		case "pty-req":
			pty = true
			r.Reply(true, nil)
		case "env", "window-change":
			if r.WantReply {
				r.Reply(true, nil)
			}
		case "shell", "exec":
			r.Reply(true, nil)
			go ssh.DiscardRequests(in)
			sh := a.shell(v, h, user)
			t := &terminal{br: bufio.NewReader(ch), w: ch, pty: pty}
			if pty {
				sh.ask = func(p string) (string, error) { return t.line(p, false) }
			}
			if r.Type == "shell" {
				sh.session(func(p string) (string, error) { return t.line(p, true) }, t)
			} else {
				var m struct{ Command string }
				ssh.Unmarshal(r.Payload, &m)
				// Input such as "echo pw | ssh host sudo -S id" belongs to the command.
				if strings.Contains(m.Command, "sudo") && strings.Contains(m.Command, "-S") && !strings.Contains(m.Command, "|") {
					if p, err := t.line("", false); err == nil {
						m.Command = "echo '" + strings.ReplaceAll(p, "'", "") + "' | " + m.Command
					}
				}
				io.WriteString(t, sh.run(m.Command))
				if c := sh.child; c != nil {
					c.parent = nil
					c.session(func(p string) (string, error) { return t.line(p, true) }, t)
				}
			}
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{uint32(sh.code)}))
			return
		default:
			r.Reply(false, nil)
		}
	}
}

// sshForward lets "ssh -J" and "-L" reach the next imaginary host. Nothing
// leaves this process: the channel is answered by another decoy.
func (a *app) sshForward(nc ssh.NewChannel, v visit, h host) {
	var m struct {
		Host  string
		Port  uint32
		From  string
		FPort uint32
	}
	if ssh.Unmarshal(nc.ExtraData(), &m) != nil {
		nc.Reject(ssh.ConnectionFailed, "open failed")
		return
	}
	t, ok := a.known(v, h, m.Host)
	if !ok || m.Port != 22 {
		a.det.note(v, "callback", h.name+": forward to "+m.Host)
		a.hold(v, 15*time.Second)
		nc.Reject(ssh.ConnectionFailed, "Connection timed out")
		return
	}
	ch, in, err := nc.Accept()
	if err != nil {
		return
	}
	go ssh.DiscardRequests(in)
	a.det.depth(v.ip, depth(t))
	a.serveSSH(chanConn{ch}, v, t)
}

type chanConn struct{ ssh.Channel }

func (chanConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (chanConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (chanConn) SetDeadline(time.Time) error      { return nil }
func (chanConn) SetReadDeadline(time.Time) error  { return nil }
func (chanConn) SetWriteDeadline(time.Time) error { return nil }

// terminal reads lines, echoing when the client asked for a terminal.
type terminal struct {
	br     *bufio.Reader
	w      io.Writer
	pty    bool
	telnet bool
}

func (t *terminal) Write(p []byte) (int, error) {
	if t.pty || t.telnet {
		_, err := io.WriteString(t.w, strings.ReplaceAll(string(p), "\n", "\r\n"))
		return len(p), err
	}
	return t.w.Write(p)
}

func (t *terminal) line(prompt string, echo bool) (string, error) {
	if t.pty || t.telnet {
		if _, err := io.WriteString(t.w, prompt); err != nil {
			return "", err
		}
	}
	var b []byte
	for {
		c, err := t.br.ReadByte()
		if err != nil {
			if len(b) > 0 {
				return string(b), nil
			}
			return "", err
		}
		switch {
		case c == 0xff && t.telnet: // telnet option: command and option bytes
			t.br.ReadByte()
			t.br.ReadByte()
		case c == '\r' || c == '\n':
			if c == '\r' && t.br.Buffered() > 0 {
				if n, _ := t.br.Peek(1); n[0] == '\n' || n[0] == 0 {
					t.br.ReadByte()
				}
			}
			if t.pty {
				io.WriteString(t.w, "\r\n")
			}
			return string(b), nil
		case c == 3 && t.pty:
			io.WriteString(t.w, "^C\r\n"+prompt)
			b = b[:0]
		case c == 4 && len(b) == 0:
			return "", io.EOF
		case (c == 127 || c == 8) && t.pty:
			if len(b) > 0 {
				b = b[:len(b)-1]
				if echo {
					io.WriteString(t.w, "\b \b")
				}
			}
		case c >= ' ' || c == '\t':
			if len(b) >= 8192 {
				return "", errors.New("line too long")
			}
			b = append(b, c)
			if echo && t.pty {
				t.w.Write([]byte{c})
			}
		}
	}
}
