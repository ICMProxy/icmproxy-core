//go:build !windows

package icmp

func normalizeRecv(buf []byte) []byte { return buf }
