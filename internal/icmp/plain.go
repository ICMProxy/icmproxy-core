package icmp

import "net"

type PlainPing struct {
	SrcIP net.IP
	ID    uint16
	Seq   uint16
	Data  []byte
}

type PlainSender interface {
	SendPlain(dst net.IP, id, seq uint16, data []byte)
}
