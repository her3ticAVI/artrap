package main

import "testing"

func TestNetstat(t *testing.T) {
	got := parseNetstat("Aktive Verbindungen\r\n\r\n  TCP    0.0.0.0:3389     0.0.0.0:0      ABHOEREN\r\n  TCP    [::]:445         [::]:0         ABHOEREN\r\n  TCP    127.0.0.1:9000   0.0.0.0:0      ABHOEREN\r\n  TCP    10.0.0.4:50111   10.0.0.9:443   HERGESTELLT\r\n  UDP    0.0.0.0:53       *:*\r\n")
	if len(got) != 2 || !got[3389] || !got[445] {
		t.Fatal(got)
	}
}
