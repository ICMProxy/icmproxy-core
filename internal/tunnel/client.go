package tunnel

import (
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"ICMPTunnel/internal/crypto"
	icmpPkg "ICMPTunnel/internal/icmp"
	"ICMPTunnel/internal/proto"
	"ICMPTunnel/internal/proxy"
	"ICMPTunnel/internal/scheduler"
	"ICMPTunnel/internal/session"
	"ICMPTunnel/internal/sysproxy"

	"golang.org/x/net/ipv4"
)

type ClientOptions struct {
	LocalDNS    bool
	SystemProxy bool
	OnConnected func()
	BypassMatch func(hostport string) bool
}

type ClientTunnel struct {
	serverIP   net.IP
	clientID   uint64
	clientPriv []byte
	clientPub  []byte // вычислен из clientPriv
	serverPub  []byte
	bindAddr   string
	opts       ClientOptions

	sess       *session.ClientSession
	sched      *scheduler.Scheduler
	cryptoSess *crypto.SessionHolder

	dead     chan struct{}
	deadOnce sync.Once

	icmpSeq atomic.Uint32
	sentAt  sync.Map // uint32(seq) - time.Time
}

func NewClientTunnel(serverIP net.IP, clientID uint64, clientPriv, serverPub []byte, socksAddr string, opts ClientOptions) (*ClientTunnel, error) {
	privKey, err := ecdh.X25519().NewPrivateKey(clientPriv)
	if err != nil {
		return nil, err
	}
	return &ClientTunnel{
		serverIP:   serverIP,
		clientID:   clientID,
		clientPriv: clientPriv,
		clientPub:  privKey.PublicKey().Bytes(),
		serverPub:  serverPub,
		bindAddr:   socksAddr,
		opts:       opts,
		sess:       session.NewClientSession(clientID),
		cryptoSess: &crypto.SessionHolder{},
		dead:       make(chan struct{}),
	}, nil
}

func (t *ClientTunnel) Run(ctx context.Context) error {
	conn, err := icmpPkg.OpenSocket("0.0.0.0")
	if err != nil {
		slog.Error("failed to open raw ICMP socket (cap_net_raw?)", "err", err)
		return err
	}
	defer conn.Close()
	slog.Info("raw ICMP socket opened", "server", t.serverIP)

	ioCtx, ioCancel := context.WithCancel(context.Background())
	defer ioCancel()

	reader := icmpPkg.NewReader(conn, ipv4.ICMPTypeEchoReply, t.cryptoSess)
	writer := icmpPkg.NewWriter(conn, ipv4.ICMPTypeEcho, t.cryptoSess)

	go reader.Run(ioCtx)
	go writer.Run(ioCtx)

	slog.Info("starting handshake", "server", t.serverIP, "clientID", t.clientID)
	if err := t.doHandshake(ctx, writer, reader.HSOut()); err != nil {
		return err
	}
	slog.Info("handshake complete, starting tunnel", "server", t.serverIP, "socks5", t.bindAddr)
	if t.opts.OnConnected != nil {
		t.opts.OnConnected()
	}

	t.sched = scheduler.New(
		func() { t.onTick(writer) },
		t.onDead,
	)

	go func() { _ = proxy.New(t.bindAddr, t.onConnect, t.opts.LocalDNS).Run(ioCtx) }()
	go t.sched.Run(ioCtx)

	if t.opts.SystemProxy {
		pAddr := loopbackAddr(t.bindAddr)
		if err := sysproxy.Set(pAddr); err != nil {
			slog.Warn("failed to set system proxy", "err", err)
		} else {
			defer func() {
				if err := sysproxy.Unset(); err != nil {
					slog.Warn("failed to restore system proxy", "err", err)
				}
			}()
		}
	}

	for {
		select {
		case <-ctx.Done():
			t.gracefulShutdown(writer)
			return nil
		case <-t.dead:
			t.sess.CloseAll()
			return nil
		case pkt, ok := <-reader.Out():
			if !ok {
				return nil
			}
			t.handleIncoming(pkt)
		}
	}
}

func (t *ClientTunnel) onDead() {
	slog.Warn("server declared dead, no reply within timeout — tearing down")
	t.deadOnce.Do(func() { close(t.dead) })
}

func (t *ClientTunnel) gracefulShutdown(sender icmpPkg.Sender) {
	hdr := proto.NewHeader(t.clientID, proto.ControlStreamID)
	hdr.SetFlag(proto.FlagBYE)
	for i := 0; i < 3; i++ {
		t.sendRequest(sender, hdr, nil)
		time.Sleep(40 * time.Millisecond)
	}
	t.sess.CloseAll()
	slog.Info("client shutdown: BYE sent, local connections closed")
}

func (t *ClientTunnel) doHandshake(ctx context.Context, writer icmpPkg.Sender, hsOut <-chan icmpPkg.HSPacket) error {
	noisePayload, hs, err := crypto.InitHS_Init(t.clientPriv, t.clientPub, t.serverPub)
	if err != nil {
		return err
	}

	// HS_Init payload: [8B ClientID] + [Noise msg + MAC1]
	initData := make([]byte, 8+len(noisePayload))
	binary.BigEndian.PutUint64(initData[:8], t.clientID)
	copy(initData[8:], noisePayload)

	send := func() {
		seq := uint16(t.icmpSeq.Add(1))
		ok := writer.Send(icmpPkg.SendRequest{
			Type:    proto.PacketTypeHS_Init,
			DstIP:   t.serverIP,
			ICMPid:  uint16(t.clientID),
			ICMPseq: seq,
			Data:    initData,
		})
		slog.Info("HS_Init ping enqueued", "server", t.serverIP, "seq", seq, "queued", ok)
	}

	send()
	retry := time.NewTicker(3 * time.Second)
	defer retry.Stop()
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	attempt := 1

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("handshake timeout after 30s")
		case <-retry.C:
			attempt++
			if attempt > 3 {
				return errors.New("handshake: no response after 3 retries")
			}
			slog.Debug("HS_Init retry", "attempt", attempt)
			send()
		case pkt := <-hsOut:
			if pkt.Type != proto.PacketTypeHS_Resp {
				continue
			}
			sess, err := crypto.CompleteHS_Init(hs, pkt.Payload)
			if err != nil {
				return err
			}
			t.cryptoSess.Set(sess)
			return nil
		}
	}
}

func (t *ClientTunnel) handleIncoming(pkt icmpPkg.RawPacket) {
	hdr := pkt.Hdr
	t.sess.Touch()
	t.sched.TouchReply()
	t.updateRTT(pkt.ICMPseq)

	if hdr.HasFlag(proto.FlagACK) {
		t.sess.AckStream(hdr.StreamID, hdr.NextACK, hdr.SACKMask, hdr.WinSize)
	} else if hdr.WinSize > 0 {
		t.sess.UpdatePeerWindow(hdr.StreamID, hdr.WinSize)
	}
	if hdr.HasFlag(proto.FlagMORE) {
		t.sched.SetFast()
	}

	if !hdr.HasFlag(proto.FlagKA) {
		slog.Debug("incoming",
			"stream", hdr.StreamID,
			"flags", hdr.FlagsString(),
			"rto", t.sess.RTT.RTO().Round(time.Millisecond),
		)
	}

	switch {
	case hdr.HasFlag(proto.FlagSYN), hdr.HasFlag(proto.FlagKA):
	case hdr.HasFlag(proto.FlagFIN), hdr.HasFlag(proto.FlagRST):
		slog.Info("stream closed by server", "stream", hdr.StreamID)
		t.sess.CloseStream(hdr.StreamID)
	default:
		if hdr.DataLen == 0 {
			break
		}
		if stream, ok := t.sess.GetStream(hdr.StreamID); ok {
			assembled, complete := stream.Reassembly().Put(hdr, pkt.Data)
			if complete {
				stream.Deliver(hdr.MsgID, assembled)
				t.sess.EnqueueCtrl(stream.MakeACKPacket())
			}
		}
	}
}

func (t *ClientTunnel) onConnect(streamID uint16, target string) net.Conn {
	slog.Info("proxy connect", "stream", streamID, "target", target)
	if t.opts.BypassMatch != nil && t.opts.BypassMatch(target) {
		slog.Info("bypass: direct dial (no tunnel)", "stream", streamID, "target", target)
		conn, err := net.DialTimeout("tcp", target, 10*time.Second)
		if err != nil {
			slog.Warn("bypass dial failed", "stream", streamID, "target", target, "err", err)
			return nil
		}
		slog.Info("bypass connected", "stream", streamID, "target", target)
		return conn
	}
	stream := t.sess.GetOrCreateStream(streamID)
	stream.EnqueueSYN(target)
	slog.Debug("stream opened via tunnel", "stream", streamID, "target", target)
	return session.NewStreamConn(stream, t.sess)
}

func (t *ClientTunnel) Session() *session.ClientSession { return t.sess }

func (t *ClientTunnel) onTick(sender icmpPkg.Sender) {
	t.gcSentAt()

	for _, td := range t.sess.DrainTeardowns() {
		hdr := proto.NewHeader(t.clientID, td.StreamID)
		if td.IsRST {
			hdr.SetFlag(proto.FlagRST)
		} else {
			hdr.SetFlag(proto.FlagFIN)
		}
		t.sendRequest(sender, hdr, nil)
	}

	rto := t.sess.RTT.RTO()
	batchSize := int(t.sess.Window().Cwnd())
	sent := 0

	retx := t.sess.RetransmitMissing(rto)
	for _, p := range retx {
		p.Hdr.SetFlag(proto.FlagRETX)
		if st, ok := t.sess.GetStream(p.Hdr.StreamID); ok {
			p.Hdr.WinSize = st.RxWindow()
		}
		if !t.sendRetx(sender, p.Hdr, p.Data) {
			t.sess.Window().OnCongestion()
			goto done
		}
		sent++
	}
	if len(retx) > 0 {
		slog.Debug("retransmit", "count", len(retx), "rto", rto.Round(time.Millisecond))
	}

	for i := 0; i < batchSize; i++ {
		pkt, st, ok := t.sess.NextTxPacket()
		if !ok {
			break
		}
		if st != nil {
			pkt.Hdr.WinSize = st.RxWindow()
		}
		if !t.sendRequest(sender, pkt.Hdr, pkt.Data) {
			t.sess.Window().OnCongestion()
			break
		}
		sent++
	}

done:
	if t.sess.HasPendingTx() {
		t.sched.SetFast()
	}

	if sent == 0 {
		kaHdr := proto.NewHeader(t.clientID, proto.ControlStreamID)
		kaHdr.SetFlag(proto.FlagKA)
		t.sendRequest(sender, kaHdr, nil)
	}
}

func (t *ClientTunnel) sendRequest(sender icmpPkg.Sender, hdr proto.TunnelHeader, data []byte) bool {
	seq := uint16(t.icmpSeq.Add(1))
	t.sentAt.Store(uint32(seq), time.Now())
	return sender.Send(icmpPkg.SendRequest{
		Type:    proto.PacketTypeTransport,
		DstIP:   t.serverIP,
		ICMPid:  uint16(t.clientID),
		ICMPseq: seq,
		Hdr:     hdr,
		Data:    data,
	})
}

func (t *ClientTunnel) sendRetx(sender icmpPkg.Sender, hdr proto.TunnelHeader, data []byte) bool {
	seq := uint16(t.icmpSeq.Add(1))
	return sender.Send(icmpPkg.SendRequest{
		Type:    proto.PacketTypeTransport,
		DstIP:   t.serverIP,
		ICMPid:  uint16(t.clientID),
		ICMPseq: seq,
		Hdr:     hdr,
		Data:    data,
	})
}

func (t *ClientTunnel) gcSentAt() {
	cutoff := time.Now().Add(-30 * time.Second)
	t.sentAt.Range(func(k, v any) bool {
		if v.(time.Time).Before(cutoff) {
			t.sentAt.Delete(k)
		}
		return true
	})
}

func (t *ClientTunnel) updateRTT(seq uint16) {
	if v, ok := t.sentAt.LoadAndDelete(uint32(seq)); ok {
		rtt := time.Since(v.(time.Time))
		t.sess.RTT.Update(rtt)
	}
}

func loopbackAddr(bind string) string {
	_, port, err := net.SplitHostPort(bind)
	if err != nil {
		return bind
	}
	return net.JoinHostPort("127.0.0.1", port)
}
