package session

import (
	"sync"
	"sync/atomic"
	"time"

	"ICMPTunnel/internal/fragment"
	"ICMPTunnel/internal/proto"
	"ICMPTunnel/internal/scheduler"
)

const (
	stateOpen   uint32 = 0
	stateClosed uint32 = 1
)

type streamMeta struct {
	target    string
	startedAt time.Time
}

type Stream struct {
	id       uint16
	clientID uint64
	state    atomic.Uint32
	done     chan struct{}

	meta atomic.Pointer[streamMeta]

	txBytes  atomic.Uint64
	rxBytes  atomic.Uint64
	closedAt atomic.Int64

	// RX
	rxChan      chan []byte
	deliverIn   chan []byte
	deliverDone chan struct{}
	reassembly  *fragment.ReassemblyTable
	dqMu        sync.Mutex
	dqPend      map[uint32][]byte
	dqNext      uint32

	// TX
	txMsgID         atomic.Uint32
	sndUna          atomic.Uint32
	peerRwnd        atomic.Uint32
	streamWinOpened chan struct{}
	txRetx          *scheduler.RetxBuffer
	txChan          chan fragment.Packet
	synHandled      atomic.Bool
}

func NewStream(id uint16, clientID uint64) *Stream {
	s := &Stream{
		id:              id,
		clientID:        clientID,
		done:            make(chan struct{}),
		rxChan:          make(chan []byte, 64),
		deliverIn:       make(chan []byte, 256),
		deliverDone:     make(chan struct{}),
		reassembly:      fragment.NewReassemblyTable(),
		dqPend:          make(map[uint32][]byte),
		txRetx:          scheduler.NewRetxBuffer(),
		txChan:          make(chan fragment.Packet, 256),
		streamWinOpened: make(chan struct{}, 1),
	}
	go s.deliveryLoop()
	return s
}

func (s *Stream) deliveryLoop() {
	defer close(s.deliverDone)
	for {
		select {
		case d := <-s.deliverIn:
			select {
			case s.rxChan <- d:
			case <-s.done:
				return
			}
		case <-s.done:
			return
		}
	}
}

func (s *Stream) ID() uint16 { return s.id }

func (s *Stream) Reassembly() *fragment.ReassemblyTable { return s.reassembly }

func (s *Stream) TryMarkSYNHandled() bool {
	return s.synHandled.CompareAndSwap(false, true)
}

// effectiveWindow возвращает окно отправки в сообщениях. Если peerRwnd = 0, берём максимум
func (s *Stream) effectiveWindow() uint32 {
	rw := s.peerRwnd.Load()
	if rw == 0 || rw > proto.MaxMsgWindow {
		return proto.MaxMsgWindow
	}
	return rw
}

func (s *Stream) SetPeerRwnd(w uint16) {
	if w > 0 {
		s.peerRwnd.Store(uint32(w))
	}
}

// RxWindow возвращает свободное окно приёма в сообщениях
func (s *Stream) RxWindow() uint16 {
	s.dqMu.Lock()
	pending := len(s.dqPend)
	s.dqMu.Unlock()
	free := proto.MaxMsgWindow - pending
	if free < 0 {
		return 0
	}
	return uint16(free)
}

func (s *Stream) EnqueueSYN(target string) {
	s.meta.Store(&streamMeta{target: target, startedAt: time.Now()})

	hdr := proto.NewHeader(s.clientID, s.id)
	hdr.SetFlag(proto.FlagSYN)
	hdr.DataLen = uint16(len(target))
	pkt := fragment.Packet{Hdr: hdr, Data: []byte(target)}
	select {
	case s.txChan <- pkt:
	case <-s.done:
	}
}

// Enqueue фрагментирует данные, сохраняет в retx и кладёт в txChan
func (s *Stream) Enqueue(data []byte) bool {
	// ждём, пока окно позволит ещё одно сообщение
	for {
		if s.IsClosed() {
			return false
		}
		inflight := s.txMsgID.Load() - s.sndUna.Load()
		if inflight < s.effectiveWindow() {
			break
		}
		select {
		case <-s.streamWinOpened:
		case <-s.done:
			return false
		}
	}

	msgID := s.txMsgID.Add(1) - 1
	base := proto.NewHeader(s.clientID, s.id)
	base.MsgID = msgID
	nextACK, sackMask := s.ACKState()
	base.NextACK = nextACK
	base.SACKMask = sackMask
	base.SetFlag(proto.FlagACK)
	pkts := fragment.Fragment(data, base)
	s.txRetx.Store(msgID, pkts)
	for _, p := range pkts {
		select {
		case s.txChan <- p:
		case <-s.done:
			return false
		}
	}
	s.txBytes.Add(uint64(len(data)))
	return true
}

func (s *Stream) NextTxPacket() (fragment.Packet, bool) {
	select {
	case p := <-s.txChan:
		return p, true
	default:
		return fragment.Packet{}, false
	}
}

func (s *Stream) HasPendingTx() bool { return len(s.txChan) > 0 }

// AckTx удаляет подтверждённые сообщения из retx-буфера и сигнализирует об открытии окна
// Возвращает число подтверждённых сообщений
func (s *Stream) AckTx(nextACK, sackMask uint32) int {
	freed := s.txRetx.Ack(nextACK, sackMask)
	for {
		old := s.sndUna.Load()
		if nextACK <= old {
			break
		}
		if s.sndUna.CompareAndSwap(old, nextACK) {
			break
		}
	}
	if freed > 0 {
		select {
		case s.streamWinOpened <- struct{}{}:
		default:
		}
	}
	return freed
}

func (s *Stream) MakeACKPacket() fragment.Packet {
	nextACK, sackMask := s.ACKState()
	hdr := proto.NewHeader(s.clientID, s.id)
	hdr.SetFlag(proto.FlagACK)
	hdr.NextACK = nextACK
	hdr.SACKMask = sackMask
	hdr.WinSize = s.RxWindow()
	return fragment.Packet{Hdr: hdr}
}

// RetransmitMissing возвращает пакеты, ожидающие ретрансмиссии дольше RTO
// gaveUp = true, если хотя бы одно сообщение превысило maxRetx
func (s *Stream) RetransmitMissing(rto time.Duration) (pkts []fragment.Packet, gaveUp bool) {
	for _, m := range s.txRetx.Missing(rto) {
		if m.GaveUp {
			gaveUp = true
			continue
		}
		s.txRetx.TouchSentAt(m.MsgID)
		pkts = append(pkts, m.Packets...)
	}
	return
}

func (s *Stream) Deliver(msgID uint32, data []byte) {
	s.dqMu.Lock()
	var toDeliver [][]byte
	switch {
	case msgID == s.dqNext:
		toDeliver = append(toDeliver, data)
		s.dqNext++
		for {
			d, ok := s.dqPend[s.dqNext]
			if !ok {
				break
			}
			toDeliver = append(toDeliver, d)
			delete(s.dqPend, s.dqNext)
			s.dqNext++
		}
	case msgID > s.dqNext:
		s.dqPend[msgID] = data
	}
	s.dqMu.Unlock()

	for _, d := range toDeliver {
		s.rxBytes.Add(uint64(len(d)))
		select {
		case s.deliverIn <- d:
		case <-s.done:
			return
		}
	}
}

func (s *Stream) ACKState() (nextACK uint32, sackMask uint32) {
	s.dqMu.Lock()
	defer s.dqMu.Unlock()
	nextACK = s.dqNext
	for msgID := range s.dqPend {
		if off := msgID - s.dqNext; off < 32 {
			sackMask |= 1 << off
		}
	}
	return
}

func (s *Stream) RxChan() <-chan []byte { return s.rxChan }

func (s *Stream) Close() {
	if s.state.CompareAndSwap(stateOpen, stateClosed) {
		s.closedAt.Store(time.Now().UnixNano())
		close(s.done)
		<-s.deliverDone
		close(s.rxChan)
	}
}

func (s *Stream) IsClosed() bool { return s.state.Load() == stateClosed }

func (s *Stream) TotalTx() uint64 { return s.txBytes.Load() }

func (s *Stream) TotalRx() uint64 { return s.rxBytes.Load() }

type StreamStats struct {
	ID        uint16
	Target    string
	Active    bool
	StartedAt time.Time
	ClosedAt  time.Time
	TotalTx   uint64
	TotalRx   uint64
}

func (s *Stream) Stats() StreamStats {
	var target string
	var startedAt time.Time
	if m := s.meta.Load(); m != nil {
		target = m.target
		startedAt = m.startedAt
	}
	var closedAt time.Time
	if v := s.closedAt.Load(); v != 0 {
		closedAt = time.Unix(0, v)
	}
	return StreamStats{
		ID:        s.id,
		Target:    target,
		Active:    !s.IsClosed(),
		StartedAt: startedAt,
		ClosedAt:  closedAt,
		TotalTx:   s.txBytes.Load(),
		TotalRx:   s.rxBytes.Load(),
	}
}
