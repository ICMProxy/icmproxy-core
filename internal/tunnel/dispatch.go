package tunnel

import (
	"log/slog"

	icmpPkg "ICMPTunnel/internal/icmp"
	"ICMPTunnel/internal/proto"
	"ICMPTunnel/internal/session"
)

type Handlers struct {
	OnSYN func(sess *session.ClientSession, pkt icmpPkg.RawPacket)
	OnKA  func(sess *session.ClientSession, pkt icmpPkg.RawPacket)
	OnACK func(sess *session.ClientSession)
}

type Dispatcher struct {
	mgr      *session.Manager
	handlers Handlers
}

func NewDispatcher(mgr *session.Manager, h Handlers) *Dispatcher {
	return &Dispatcher{mgr: mgr, handlers: h}
}

func (d *Dispatcher) Handle(pkt icmpPkg.RawPacket) *session.ClientSession {
	hdr := pkt.Hdr
	sess := d.mgr.GetOrCreate(hdr.ClientID)
	sess.Touch()
	sess.SetSrcIP(pkt.SrcIP)

	if hdr.HasFlag(proto.FlagACK) {
		sess.AckStream(hdr.StreamID, hdr.NextACK, hdr.SACKMask, hdr.WinSize)
		if d.handlers.OnACK != nil {
			d.handlers.OnACK(sess)
		}
	} else if hdr.WinSize > 0 {
		sess.UpdatePeerWindow(hdr.StreamID, hdr.WinSize)
	}

	switch {
	case hdr.HasFlag(proto.FlagSYN):
		sess.GetOrCreateStream(hdr.StreamID)
		if d.handlers.OnSYN != nil {
			d.handlers.OnSYN(sess, pkt)
		}
	case hdr.HasFlag(proto.FlagKA):
		if d.handlers.OnKA != nil {
			d.handlers.OnKA(sess, pkt)
		}
	case hdr.HasFlag(proto.FlagFIN), hdr.HasFlag(proto.FlagRST):
		sess.CloseStream(hdr.StreamID)
	default:
		d.handleData(sess, pkt)
	}

	return sess
}

func (d *Dispatcher) handleData(sess *session.ClientSession, pkt icmpPkg.RawPacket) {
	if pkt.Hdr.DataLen == 0 {
		return
	}
	stream, ok := sess.GetStream(pkt.Hdr.StreamID)
	if !ok {
		return
	}

	nextACK, _ := stream.ACKState()
	switch {
	case pkt.Hdr.MsgID < nextACK:
		slog.Debug("duplicate msg below window, dropping",
			"client", pkt.Hdr.ClientID,
			"stream", pkt.Hdr.StreamID,
			"msgID", pkt.Hdr.MsgID,
			"nextACK", nextACK,
		)
		return
	case pkt.Hdr.MsgID >= nextACK+proto.MaxMsgWindow:
		slog.Warn("msg above rx window, dropping",
			"client", pkt.Hdr.ClientID,
			"stream", pkt.Hdr.StreamID,
			"msgID", pkt.Hdr.MsgID,
			"nextACK", nextACK,
		)
		return
	}

	sess.AddRx(uint64(len(pkt.Data)))
	assembled, complete := stream.Reassembly().Put(pkt.Hdr, pkt.Data)
	if complete {
		stream.Deliver(pkt.Hdr.MsgID, assembled)
	}
}
