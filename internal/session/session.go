package session

import (
	"log/slog"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"ICMPTunnel/internal/fragment"
	"ICMPTunnel/internal/scheduler"
)

type PendingTeardown struct {
	StreamID uint16
	IsRST    bool
}

type ClientSession struct {
	clientID  uint64
	streams   sync.Map // uint16 - *Stream
	RTT       scheduler.RTTEstimator
	lastSeen  atomic.Int64
	srcIP     atomic.Pointer[net.IP]
	teardowns chan PendingTeardown
	window    *SessionWindow
	rrCursor  atomic.Uint64 // курсор по активным стримам
	ctrlQueue chan fragment.Packet
	rxBytes   atomic.Int64
	txBytes   atomic.Int64

	// накопленные байты из уже закрытых стримов (для суммирования в метриках)
	closedStreamTx atomic.Uint64
	closedStreamRx atomic.Uint64
}

func NewClientSession(clientID uint64) *ClientSession {
	s := &ClientSession{
		clientID:  clientID,
		teardowns: make(chan PendingTeardown, 64),
		window:    NewSessionWindow(),
		ctrlQueue: make(chan fragment.Packet, 64),
	}
	s.Touch()
	return s
}

func (s *ClientSession) Window() *SessionWindow { return s.window }

func (s *ClientSession) EnqueueCtrl(pkt fragment.Packet) {
	select {
	case s.ctrlQueue <- pkt:
	default:
	}
}

func (s *ClientSession) ClientID() uint64 { return s.clientID }

func (s *ClientSession) GetOrCreateStream(id uint16) *Stream {
	v, _ := s.streams.LoadOrStore(id, NewStream(id, s.clientID))
	return v.(*Stream)
}

func (s *ClientSession) GetStream(id uint16) (*Stream, bool) {
	v, ok := s.streams.Load(id)
	if !ok {
		return nil, false
	}
	return v.(*Stream), true
}

func (s *ClientSession) CloseStream(id uint16) {
	if v, ok := s.streams.LoadAndDelete(id); ok {
		st := v.(*Stream)
		s.closedStreamTx.Add(st.TotalTx())
		s.closedStreamRx.Add(st.TotalRx())
		st.Close()
	}
}

func (s *ClientSession) CloseAll() {
	s.streams.Range(func(k, v any) bool {
		st := v.(*Stream)
		s.closedStreamTx.Add(st.TotalTx())
		s.closedStreamRx.Add(st.TotalRx())
		st.Close()
		s.streams.Delete(k)
		return true
	})
}

func (s *ClientSession) ShutdownStream(id uint16, rst bool) {
	if v, ok := s.streams.LoadAndDelete(id); ok {
		st := v.(*Stream)
		s.closedStreamTx.Add(st.TotalTx())
		s.closedStreamRx.Add(st.TotalRx())
		st.Close()
		select {
		case s.teardowns <- PendingTeardown{StreamID: id, IsRST: rst}:
		default:
		}
	}
}

func (s *ClientSession) DrainTeardowns() []PendingTeardown {
	var out []PendingTeardown
	for {
		select {
		case td := <-s.teardowns:
			out = append(out, td)
		default:
			return out
		}
	}
}

// NextTxPacket возвращает следующий исходящий фрагмент
// Для пакетов из ctrlQueue возвращает nil *Stream
func (s *ClientSession) NextTxPacket() (fragment.Packet, *Stream, bool) {
	select {
	case pkt := <-s.ctrlQueue:
		return pkt, nil, true
	default:
	}

	// DRR по потокам данных
	var active []*Stream
	s.streams.Range(func(k, v any) bool {
		if v.(*Stream).HasPendingTx() {
			active = append(active, v.(*Stream))
		}
		return true
	})
	if len(active) == 0 {
		return fragment.Packet{}, nil, false
	}
	sort.Slice(active, func(i, j int) bool { return active[i].ID() < active[j].ID() })

	n := uint32(len(active))
	start := uint32(s.rrCursor.Load()) % n
	for i := uint32(0); i < n; i++ {
		idx := (start + i) % n
		st := active[idx]
		if pkt, ok := st.NextTxPacket(); ok {
			s.rrCursor.Store(uint64(idx + 1))
			return pkt, st, true
		}
	}
	return fragment.Packet{}, nil, false
}

func (s *ClientSession) HasPendingTx() bool {
	found := false
	s.streams.Range(func(k, v any) bool {
		if v.(*Stream).HasPendingTx() {
			found = true
			return false
		}
		return true
	})
	return found
}

// RetransmitMissing собирает пакеты со всех стримов, ожидающие ретрансмиссии дольше RTO
func (s *ClientSession) RetransmitMissing(rto time.Duration) []fragment.Packet {
	var out []fragment.Packet
	s.streams.Range(func(k, v any) bool {
		stream := v.(*Stream)
		pkts, gaveUp := stream.RetransmitMissing(rto)
		out = append(out, pkts...)
		if gaveUp {
			s.ShutdownStream(stream.ID(), true)
		}
		return true
	})
	return out
}

// AckStream обрабатывает входящий ACK для стрима
func (s *ClientSession) AckStream(streamID uint16, nextACK, sackMask uint32, peerRwnd uint16) {
	if st, ok := s.GetStream(streamID); ok {
		freed := st.AckTx(nextACK, sackMask)
		if freed > 0 {
			s.window.OnAck(int64(freed))
		}
		if peerRwnd > 0 {
			st.SetPeerRwnd(peerRwnd)
		}
	}
}

// UpdatePeerWindow обновляет только окно приёма пира для стрима (без обработки ACK)
func (s *ClientSession) UpdatePeerWindow(streamID uint16, winSize uint16) {
	if winSize > 0 {
		if st, ok := s.GetStream(streamID); ok {
			st.SetPeerRwnd(winSize)
		}
	}
}

func (s *ClientSession) AddRx(n uint64) { s.rxBytes.Add(int64(n)) }
func (s *ClientSession) AddTx(n uint64) { s.txBytes.Add(int64(n)) }

func (s *ClientSession) DrainTraffic() (rx, tx uint64) {
	return uint64(s.rxBytes.Swap(0)), uint64(s.txBytes.Swap(0))
}

func (s *ClientSession) Touch() {
	s.lastSeen.Store(time.Now().UnixNano())
}

func (s *ClientSession) LastSeen() time.Time {
	return time.Unix(0, s.lastSeen.Load())
}

func (s *ClientSession) GCReassembly(maxAge time.Duration) {
	s.streams.Range(func(k, v any) bool {
		st := v.(*Stream)
		if n := st.Reassembly().GC(maxAge); n > 0 {
			slog.Warn("reassembly GC: cleaned up unfinished silent stream builds",
				"client", s.clientID,
				"stream", st.ID(),
				"evicted", n,
			)
		}
		return true
	})
}

func (s *ClientSession) SetSrcIP(ip net.IP) {
	clone := make(net.IP, len(ip))
	copy(clone, ip)
	s.srcIP.Store(&clone)
}

func (s *ClientSession) SrcIP() net.IP {
	if p := s.srcIP.Load(); p != nil {
		return *p
	}
	return nil
}

func (s *ClientSession) Range(fn func(*Stream) bool) {
	s.streams.Range(func(_, v any) bool {
		return fn(v.(*Stream))
	})
}

// ClosedStreamBytes возвращает суммарные байты TX и RX по всем стримам. Для метрик
func (s *ClientSession) ClosedStreamBytes() (tx, rx uint64) {
	return s.closedStreamTx.Load(), s.closedStreamRx.Load()
}
