package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

const vaultRounds = 600000

func vaultReadme(n host) string {
	return fmt.Sprintf("handover.enc holds the login for %s.\nIt is sealed with a four-digit PIN:\n\n  openssl enc -d -aes-256-cbc -pbkdf2 -iter %d -a -in handover.enc\n\nThe older archive inside uses a five-digit PIN.\n", n.name, vaultRounds)
}

// vault returns a real encrypted file with a real, short PIN. Opening it costs
// the visitor minutes to hours of their own processor time. We compute it once.
func (a *app) vault(v visit, h, n host) string {
	k := v.id + "|" + h.path
	a.mu.Lock()
	s, ok := a.vaults[k]
	a.mu.Unlock()
	if ok {
		return s
	}
	a.crack <- struct{}{}
	defer func() { <-a.crack }()
	r := a.rng("pin", v.id, h.path)
	inner := a.seal(fmt.Sprintf("%05d", 20000+r.IntN(80000)), "in"+k, "archive index\n\nNothing newer than 2024 is kept here. Current data: "+n.name+"\n")
	s = a.seal(fmt.Sprintf("%04d", 3000+r.IntN(7000)), "out"+k,
		fmt.Sprintf("handover\nhost: %s\nuser: %s\npassword: %s\n\nolder archive:\n%s", n.name, n.user, n.pass, inner))
	a.mu.Lock()
	if len(a.vaults) >= 2000 {
		clear(a.vaults)
	}
	a.vaults[k] = s
	a.mu.Unlock()
	return s
}

// seal writes the format of: openssl enc -aes-256-cbc -pbkdf2 -a
func (a *app) seal(pin, id, text string) string {
	salt := a.mac("salt", id)[:8]
	kiv, err := pbkdf2.Key(sha256.New, pin, salt, vaultRounds, 48)
	if err != nil {
		return ""
	}
	pad := 16 - len(text)%16
	b := append([]byte(text), strings.Repeat(string(rune(pad)), pad)...)
	c, _ := aes.NewCipher(kiv[:32])
	cipher.NewCBCEncrypter(c, kiv[32:]).CryptBlocks(b, b)
	e := base64.StdEncoding.EncodeToString(append(append([]byte("Salted__"), salt...), b...))
	var sb strings.Builder
	for len(e) > 64 {
		sb.WriteString(e[:64] + "\n")
		e = e[64:]
	}
	return sb.String() + e + "\n"
}

// deadHash looks like a bcrypt hash but is random, so cracking never succeeds.
func (a *app) deadHash(parts ...string) string {
	const abc = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	r := a.rng(append([]string{"hash"}, parts...)...)
	b := make([]byte, 53)
	for i := range b {
		b[i] = abc[r.IntN(64)]
	}
	b[21] = ".Oeu"[r.IntN(4)]
	b[52] = abc[r.IntN(16)*4]
	return "$2b$12$" + string(b)
}
