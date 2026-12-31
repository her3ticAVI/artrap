//go:build !linux || 386 || s390x

package main

import "net"

func originalPort(c net.Conn) int { return c.LocalAddr().(*net.TCPAddr).Port }

func listeningPorts() map[int]bool { return nil }
