//go:build linux && !386 && !s390x

package main

import (
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// originalPort returns the port the client dialled before the redirect.
func originalPort(c net.Conn) int {
	local := c.LocalAddr().(*net.TCPAddr)
	t, ok := c.(*net.TCPConn)
	if !ok {
		return local.Port
	}
	raw, err := t.SyscallConn()
	if err != nil {
		return local.Port
	}
	level := syscall.IPPROTO_IP
	if local.IP.To4() == nil {
		level = syscall.IPPROTO_IPV6
	}
	port := local.Port
	raw.Control(func(fd uintptr) {
		var b [28]byte // big enough for sockaddr_in6
		n := uint32(len(b))
		const originalDst = 80
		if _, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, uintptr(level), originalDst, uintptr(unsafe.Pointer(&b)), uintptr(unsafe.Pointer(&n)), 0); e == 0 {
			port = int(b[2])<<8 | int(b[3])
		}
	})
	return port
}

// listeningPorts finds the real services of this machine that others can reach.
func listeningPorts() map[int]bool {
	out := map[int]bool{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, _ := os.ReadFile(f)
		for _, l := range strings.Split(string(b), "\n") {
			x := strings.Fields(l)
			if len(x) < 4 || x[3] != "0A" {
				continue
			}
			host, port, _ := strings.Cut(x[1], ":")
			if strings.HasSuffix(host, "7F") && len(host) == 8 || host == "00000000000000000000000001000000" {
				continue // loopback only
			}
			if p, err := strconv.ParseInt(port, 16, 32); err == nil {
				out[int(p)] = true
			}
		}
	}
	return out
}
