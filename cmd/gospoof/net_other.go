//go:build !windows && (!linux || 386 || s390x)

package main

func listeningPorts() map[int]bool { return nil }
