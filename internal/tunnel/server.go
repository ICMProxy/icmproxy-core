package tunnel

import (
	"context"
	"log/slog"
	"net"
	"os"
	"time"

	"ICMPTunnel/internal/crypto"
	icmpPkg "ICMPTunnel/internal/icmp"
	"ICMPTunnel/internal/proto"
	"ICMPTunnel/internal/session"
	"ICMPTunnel/internal/storage"

	"golang.org/x/net/ipv4"
)

type ServerTunnel struct {
	bindAddr string
	dbPath   string
	mgr      *session.Manager
}

func NewServerTunnel(bindAddr, dbPath string) *ServerTunnel {
	return &ServerTunnel{
		bindAddr: bindAddr,
		dbPath:   dbPath,
		mgr:      session.NewManager(),
	}
}

func (t *ServerTunnel) Run(ctx context.Context) error {
	suppressKernelICMP()
	defer restoreKernelICMP()

	store, err := storage.Open(t.dbPath)
	if err != nil {
		return err
	}
	defer store.Close()
	defer t.flushTraffic(store)

	serverPriv, serverPub, err := store.ServerKeys()
	if err != nil {
		return err
	}
	cryptoMgr := crypto.NewManager(serverPriv, serverPub)

	conn, err := icmpPkg.OpenSocket(t.bindAddr)
	if err != nil {
		return err
	}
	defer conn.Close()

	reader := icmpPkg.NewReader(conn, ipv4.ICMPTypeEcho, cryptoMgr)
	writer := icmpPkg.NewWriter(conn, ipv4.ICMPTypeEchoReply, cryptoMgr)

	go reader.Run(ctx)
	go writer.Run(ctx)
	go t.mgr.GC(ctx, 5*time.Minute)
	go t.flushLoop(ctx, store)

	var sender icmpPkg.Sender = writer
	dispatch := NewDispatcher(t.mgr, Handlers{
		OnSYN: func(sess *session.ClientSession, pkt icmpPkg.RawPacket) {
			go t.handleSYN(sess, pkt, sender)
		},
	})

	slog.Info("server ready", "bind", t.bindAddr, "db", t.dbPath)

	for {
		select {
		case <-ctx.Done():
			t.shutdown(cryptoMgr)
			return nil

		case pp, ok := <-reader.PlainOut():
			if !ok {
				return nil
			}
			writer.SendPlain(pp.SrcIP, pp.ID, pp.Seq, pp.Data)

		case hsPkt, ok := <-reader.HSOut():
			if !ok {
				return nil
			}
			if hsPkt.Type == proto.PacketTypeHS_Init {
				go t.handleHSInit(hsPkt, store, cryptoMgr, sender, writer)
			}

		case pkt, ok := <-reader.Out():
			if !ok {
				return nil
			}

			if pkt.Hdr.HasFlag(proto.FlagBYE) {
				slog.Info("client disconnect (BYE)", "client", pkt.Hdr.ClientID)
				t.mgr.Delete(pkt.Hdr.ClientID)
				cryptoMgr.Remove(pkt.Hdr.ClientID)
				continue
			}
			sess := dispatch.Handle(pkt)
			if !pkt.Hdr.HasFlag(proto.FlagSYN) {
				t.sendReply(sess, pkt, sender)
			}
		}
	}
}

const trafficFlushInterval = 30 * time.Second

func (t *ServerTunnel) flushLoop(ctx context.Context, store *storage.Store) {
	ticker := time.NewTicker(trafficFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			t.flushTraffic(store)
		}
	}
}

func (t *ServerTunnel) shutdown(cryptoMgr *crypto.Manager) {
	n := 0
	t.mgr.Range(func(sess *session.ClientSession) {
		sess.CloseAll()
		cryptoMgr.Remove(sess.ClientID())
		n++
	})
	slog.Info("server shutdown: closed all client sessions", "sessions", n)
}

func (t *ServerTunnel) flushTraffic(store *storage.Store) {
	t.mgr.Range(func(sess *session.ClientSession) {
		rx, tx := sess.DrainTraffic()
		if rx == 0 && tx == 0 {
			return
		}
		if err := store.AddTraffic(sess.ClientID(), rx, tx); err != nil {
			slog.Warn("flush traffic failed", "client", sess.ClientID(), "err", err)
		}
	})
}

func (t *ServerTunnel) handleHSInit(
	hsPkt icmpPkg.HSPacket,
	store *storage.Store,
	cryptoMgr *crypto.Manager,
	sender icmpPkg.Sender,
	ps icmpPkg.PlainSender,
) {
	plainReply := func() {
		data := append([]byte{hsPkt.Type}, hsPkt.Payload...)
		ps.SendPlain(hsPkt.SrcIP, hsPkt.ICMPid, hsPkt.ICMPseq, data)
	}

	payload := hsPkt.Payload
	if len(payload) < 8 {
		slog.Warn("HS_Init too short", "src", hsPkt.SrcIP)
		plainReply()
		return
	}
	clientID := uint64(payload[0])<<56 | uint64(payload[1])<<48 | uint64(payload[2])<<40 |
		uint64(payload[3])<<32 | uint64(payload[4])<<24 | uint64(payload[5])<<16 |
		uint64(payload[6])<<8 | uint64(payload[7])
	noiseAndMAC := payload[8:]

	client, err := store.GetClient(clientID)
	if err != nil {
		slog.Warn("HS_Init from unknown client", "client", clientID, "src", hsPkt.SrcIP)
		plainReply()
		return
	}

	hsResp, sess, err := cryptoMgr.HandleHS_Init(noiseAndMAC, client.PubKey)
	if err != nil {
		slog.Warn("HS_Init rejected", "client", clientID, "err", err)
		plainReply()
		return
	}

	cryptoMgr.Establish(clientID, sess)
	if err := store.TouchConnected(clientID); err != nil {
		slog.Warn("touch last_conn failed", "client", clientID, "err", err)
	}
	slog.Info("handshake established", "client", clientID, "src", hsPkt.SrcIP)

	sender.Send(icmpPkg.SendRequest{
		Type:    proto.PacketTypeHS_Resp,
		DstIP:   hsPkt.SrcIP,
		ICMPid:  hsPkt.ICMPid,
		ICMPseq: hsPkt.ICMPseq,
		Data:    hsResp,
	})
}

func (t *ServerTunnel) handleSYN(sess *session.ClientSession, pkt icmpPkg.RawPacket, sender icmpPkg.Sender) {
	stream := sess.GetOrCreateStream(pkt.Hdr.StreamID)
	if !stream.TryMarkSYNHandled() {
		slog.Debug("syn duplicate, ignoring", "client", pkt.Hdr.ClientID, "stream", pkt.Hdr.StreamID)
		t.sendReply(sess, pkt, sender)
		return
	}

	target := string(pkt.Data)
	slog.Info("syn", "client", pkt.Hdr.ClientID, "stream", pkt.Hdr.StreamID, "target", target)

	targetConn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		slog.Warn("syn dial failed", "target", target, "err", err)
		sess.ShutdownStream(pkt.Hdr.StreamID, true)
		t.sendReply(sess, pkt, sender)
		return
	}
	slog.Info("syn connected", "client", pkt.Hdr.ClientID, "stream", pkt.Hdr.StreamID, "target", target)

	go func() {
		defer targetConn.Close()
		defer func() {
			sess.ShutdownStream(pkt.Hdr.StreamID, false)
			slog.Info("stream closed (target→tunnel)", "client", pkt.Hdr.ClientID, "stream", pkt.Hdr.StreamID)
		}()
		buf := make([]byte, proto.MaxPayload*4)
		for {
			n, err := targetConn.Read(buf)
			if n > 0 {
				data := make([]byte, n)
				copy(data, buf[:n])
				stream.Enqueue(data)
				slog.Debug("target read", "stream", pkt.Hdr.StreamID, "bytes", n)
			}
			if err != nil {
				return
			}
		}
	}()

	go func() {
		defer targetConn.Close()
		for data := range stream.RxChan() {
			if _, err := targetConn.Write(data); err != nil {
				slog.Debug("target write error", "stream", pkt.Hdr.StreamID, "err", err)
				sess.ShutdownStream(pkt.Hdr.StreamID, false)
				return
			}
			slog.Debug("target write", "stream", pkt.Hdr.StreamID, "bytes", len(data))
		}
	}()

	t.sendReply(sess, pkt, sender)
}

func (t *ServerTunnel) sendReply(sess *session.ClientSession, req icmpPkg.RawPacket, sender icmpPkg.Sender) {
	if sess.SrcIP() == nil {
		return
	}

	send := func(hdr proto.TunnelHeader, data []byte) bool {
		return sender.Send(icmpPkg.SendRequest{
			Type:    proto.PacketTypeTransport,
			DstIP:   sess.SrcIP(),
			ICMPid:  req.ICMPid,
			ICMPseq: req.ICMPseq,
			Hdr:     hdr,
			Data:    data,
		})
	}

	for _, td := range sess.DrainTeardowns() {
		hdr := proto.NewHeader(sess.ClientID(), td.StreamID)
		if td.IsRST {
			hdr.SetFlag(proto.FlagRST)
		} else {
			hdr.SetFlag(proto.FlagFIN)
		}
		send(hdr, nil)
	}

	rto := sess.RTT.RTO()
	batchSize := int(sess.Window().Cwnd())
	sent := 0

	retx := sess.RetransmitMissing(rto)
	for _, p := range retx {
		p.Hdr.SetFlag(proto.FlagRETX)
		if st, ok := sess.GetStream(p.Hdr.StreamID); ok {
			p.Hdr.WinSize = st.RxWindow()
		}
		if !send(p.Hdr, p.Data) {
			sess.Window().OnCongestion()
			goto done
		}
		sent++
	}
	if len(retx) > 0 {
		slog.Debug("retransmit", "client", req.Hdr.ClientID, "count", len(retx), "rto", rto)
	}

	for i := 0; i < batchSize; i++ {
		pkt, st, ok := sess.NextTxPacket()
		if !ok {
			break
		}
		if st != nil {
			nextACK, sackMask := st.ACKState()
			pkt.Hdr.NextACK = nextACK
			pkt.Hdr.SACKMask = sackMask
			pkt.Hdr.WinSize = st.RxWindow()
			pkt.Hdr.SetFlag(proto.FlagACK)
		}
		if sess.HasPendingTx() {
			pkt.Hdr.SetFlag(proto.FlagMORE)
		}
		if !send(pkt.Hdr, pkt.Data) {
			sess.Window().OnCongestion()
			break
		}
		sess.AddTx(uint64(len(pkt.Data)))
		sent++
	}

done:
	if sent == 0 {
		var hdr proto.TunnelHeader
		if req.Hdr.StreamID != proto.ControlStreamID {
			hdr = proto.NewHeader(req.Hdr.ClientID, req.Hdr.StreamID)
			hdr.SetFlag(proto.FlagACK)
			if st, ok := sess.GetStream(req.Hdr.StreamID); ok {
				nextACK, sackMask := st.ACKState()
				hdr.NextACK = nextACK
				hdr.SACKMask = sackMask
				hdr.WinSize = st.RxWindow()
			}
		} else {
			hdr = proto.NewHeader(req.Hdr.ClientID, proto.ControlStreamID)
			hdr.SetFlag(proto.FlagKA)
		}
		send(hdr, nil)
	}
}

func suppressKernelICMP() {
	if err := os.WriteFile("/proc/sys/net/ipv4/icmp_echo_ignore_all", []byte("1\n"), 0644); err != nil {
		slog.Warn("cannot suppress kernel ICMP replies (try NET_ADMIN cap or sysctl in compose)", "err", err)
	} else {
		slog.Info("kernel ICMP auto-reply suppressed")
	}
}

func restoreKernelICMP() {
	if err := os.WriteFile("/proc/sys/net/ipv4/icmp_echo_ignore_all", []byte("0\n"), 0644); err != nil {
		slog.Debug("cannot restore kernel ICMP replies", "err", err)
	}
}
