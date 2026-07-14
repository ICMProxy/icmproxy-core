package icmp

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"sync/atomic"

	"golang.org/x/net/icmp"

	"ICMPTunnel/internal/proto"
)

type SendRequest struct {
	Type    uint8 // proto.PacketTypeTransport / HS_Init / HS_Resp
	DstIP   net.IP
	ICMPid  uint16
	ICMPseq uint16
	Hdr     proto.TunnelHeader
	Data    []byte
}

type Writer struct {
	conn    *net.IPConn
	msgType icmp.Type
	sealer  Sealer
	in      chan SendRequest
	sent    atomic.Int64
	dropped atomic.Int64
}

func NewWriter(conn *net.IPConn, msgType icmp.Type, sealer Sealer) *Writer {
	return &Writer{
		conn:    conn,
		msgType: msgType,
		sealer:  sealer,
		in:      make(chan SendRequest, 4096),
	}
}

func (w *Writer) SendPlain(dst net.IP, id, seq uint16, data []byte) {
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case w.in <- SendRequest{Type: proto.PacketTypePlain, DstIP: dst, ICMPid: id, ICMPseq: seq, Data: cp}:
	default:
		slog.Debug("icmp plain reply dropped (writer overflow)", "dst", dst)
	}
}

func (w *Writer) Send(req SendRequest) bool {
	select {
	case w.in <- req:
		w.sent.Add(1)
		return true
	default:
		w.dropped.Add(1)
		slog.Warn("icmp writer overflow, packet dropped", "dst", req.DstIP, "stream", req.Hdr.StreamID)
		return false
	}
}

func (w *Writer) Sent() int64    { return w.sent.Load() }
func (w *Writer) Dropped() int64 { return w.dropped.Load() }

func (w *Writer) Run(ctx context.Context) {
	hdrBuf := [proto.HeaderSize]byte{}

	for {
		select {
		case <-ctx.Done():
			return
		case req, ok := <-w.in:
			if !ok {
				return
			}

			var payload []byte
			switch req.Type {
			case proto.PacketTypeTransport:
				if err := req.Hdr.Marshal(hdrBuf[:]); err != nil {
					continue
				}
				// Шифруем TunnelHeader || data целиком: третий не подделает FIN/RST/контроль.
				plain := make([]byte, proto.HeaderSize+len(req.Data))
				copy(plain, hdrBuf[:])
				copy(plain[proto.HeaderSize:], req.Data)

				nonce, ct, ok := w.sealer.Seal(req.Hdr.ClientID, plain)
				if !ok {
					w.dropped.Add(1)
					continue
				}

				payload = make([]byte, 1+8+8+len(ct))
				payload[0] = proto.PacketTypeTransport
				binary.BigEndian.PutUint64(payload[1:], req.Hdr.ClientID)
				binary.BigEndian.PutUint64(payload[9:], nonce)
				copy(payload[17:], ct)

				if !req.Hdr.HasFlag(proto.FlagKA) {
					slog.Debug("icmp tx",
						"dst", req.DstIP,
						"stream", req.Hdr.StreamID,
						"msg", req.Hdr.MsgID,
						"frag", req.Hdr.FragIdx+1, "of", req.Hdr.FragTotal,
						"flags", req.Hdr.FlagsString(),
						"bytes", req.Hdr.DataLen,
					)
				}

			case proto.PacketTypeHS_Init, proto.PacketTypeHS_Resp:
				payload = make([]byte, 1+len(req.Data))
				payload[0] = req.Type
				copy(payload[1:], req.Data)
				slog.Debug("icmp tx hs", "dst", req.DstIP, "type", req.Type, "bytes", len(req.Data))

			case proto.PacketTypePlain:
				// Ответ на нормальный пинг
				payload = req.Data

			default:
				continue
			}

			msg := &icmp.Message{
				Type: w.msgType,
				Code: 0,
				Body: &icmp.Echo{
					ID:   int(req.ICMPid),
					Seq:  int(req.ICMPseq),
					Data: payload,
				},
			}
			wb, err := msg.Marshal(nil)
			if err != nil {
				slog.Warn("icmp marshal failed", "dst", req.DstIP, "err", err)
				continue
			}
			if _, err := w.conn.WriteTo(wb, &net.IPAddr{IP: req.DstIP}); err != nil {
				w.dropped.Add(1)
				slog.Warn("icmp write failed", "dst", req.DstIP, "err", err)
			}
		}
	}
}
