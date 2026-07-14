package icmp

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"ICMPTunnel/internal/proto"
)

type RawPacket struct {
	SrcIP   net.IP
	ICMPid  uint16
	ICMPseq uint16
	Hdr     proto.TunnelHeader
	Data    []byte
}

type HSPacket struct {
	SrcIP   net.IP
	ICMPid  uint16
	ICMPseq uint16
	Type    uint8
	Payload []byte
}

type Reader struct {
	conn     *net.IPConn
	icmpType icmp.Type
	opener   Opener
	out      chan RawPacket
	hsOut    chan HSPacket
	plainOut chan PlainPing
}

func NewReader(conn *net.IPConn, icmpType icmp.Type, opener Opener) *Reader {
	return &Reader{
		conn:     conn,
		icmpType: icmpType,
		opener:   opener,
		out:      make(chan RawPacket, 256),
		hsOut:    make(chan HSPacket, 64),
		plainOut: make(chan PlainPing, 64),
	}
}

func (r *Reader) Out() <-chan RawPacket      { return r.out }
func (r *Reader) HSOut() <-chan HSPacket     { return r.hsOut }
func (r *Reader) PlainOut() <-chan PlainPing { return r.plainOut }

func (r *Reader) Run(ctx context.Context) {
	go func() {
		<-ctx.Done()
		_ = r.conn.SetReadDeadline(time.Now())
	}()

	buf := make([]byte, 65535)
	for {
		n, addr, err := r.conn.ReadFrom(buf)
		if err != nil {
			return
		}

		msg, err := icmp.ParseMessage(int(ipv4.ICMPTypeEcho.Protocol()), normalizeRecv(buf[:n]))
		if err != nil {
			continue
		}
		if msg.Type != r.icmpType {
			continue
		}

		echo, ok := msg.Body.(*icmp.Echo)
		if !ok {
			continue
		}

		srcIP := addr.(*net.IPAddr).IP

		// Зеркалим простой ping
		if len(echo.Data) < 1 {
			r.sendPlain(srcIP, uint16(echo.ID), uint16(echo.Seq), nil)
			continue
		}

		pktType := echo.Data[0]
		rest := echo.Data[1:]

		switch pktType {
		case proto.PacketTypeTransport:
			if len(rest) < 16 {
				continue
			}
			clientID := binary.BigEndian.Uint64(rest[0:8])
			nonce := binary.BigEndian.Uint64(rest[8:16])
			ct := rest[16:]

			plain, ok := r.opener.Open(clientID, nonce, ct)
			if !ok {
				slog.Debug("transport open failed, dropping", "src", srcIP, "client", clientID)
				continue
			}
			if len(plain) < proto.HeaderSize {
				continue
			}

			hdr, err := proto.Unmarshal(plain[:proto.HeaderSize])
			if err != nil {
				continue
			}
			data := make([]byte, len(plain)-proto.HeaderSize)
			copy(data, plain[proto.HeaderSize:])

			if !hdr.HasFlag(proto.FlagKA) {
				slog.Debug("icmp rx",
					"src", srcIP,
					"stream", hdr.StreamID,
					"msg", hdr.MsgID,
					"frag", hdr.FragIdx+1, "of", hdr.FragTotal,
					"flags", hdr.FlagsString(),
					"bytes", hdr.DataLen,
				)
			}

			r.out <- RawPacket{
				SrcIP:   srcIP,
				ICMPid:  uint16(echo.ID),
				ICMPseq: uint16(echo.Seq),
				Hdr:     hdr,
				Data:    data,
			}

		case proto.PacketTypeHS_Init, proto.PacketTypeHS_Resp:
			payload := make([]byte, len(rest))
			copy(payload, rest)
			slog.Debug("icmp rx hs", "src", srcIP, "type", pktType, "bytes", len(payload))
			select {
			case r.hsOut <- HSPacket{
				SrcIP:   srcIP,
				ICMPid:  uint16(echo.ID),
				ICMPseq: uint16(echo.Seq),
				Type:    pktType,
				Payload: payload,
			}:
			default:
				slog.Warn("hsOut channel full, HS packet dropped")
			}

		default:
			r.sendPlain(srcIP, uint16(echo.ID), uint16(echo.Seq), echo.Data)
		}
	}
}

func (r *Reader) sendPlain(src net.IP, id, seq uint16, data []byte) {
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case r.plainOut <- PlainPing{SrcIP: src, ID: id, Seq: seq, Data: cp}:
	default:
	}
}
