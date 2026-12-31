package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// listeningPorts reads netstat. It goes by the empty remote address, because
// the state column is translated on non-English systems.
func listeningPorts() map[int]bool {
	b, _ := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "netstat.exe"), "-an").Output()
	return parseNetstat(string(b))
}

func parseNetstat(s string) map[int]bool {
	out := map[int]bool{}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[0] != "TCP" || f[2] != "0.0.0.0:0" && f[2] != "[::]:0" || strings.HasPrefix(f[1], "127.") || strings.HasPrefix(f[1], "[::1]") {
			continue
		}
		if p, err := strconv.Atoi(f[1][strings.LastIndex(f[1], ":")+1:]); err == nil && p > 0 {
			out[p] = true
		}
	}
	return out
}
