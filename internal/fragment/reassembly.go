package fragment

import (
	"sync"
	"time"

	"ICMPTunnel/internal/proto"
)

const (
	maxFragTotal = 64
	maxEntryAge  = 30 * time.Second
)

type inFlight struct {
	frags     [][]byte
	received  uint16
	total     uint16
	createdAt time.Time
}

// ReassemblyTable собирает фрагменты по MsgID и возвращает цельное сообщение
type ReassemblyTable struct {
	mu   sync.Mutex
	msgs map[uint32]*inFlight
}

func NewReassemblyTable() *ReassemblyTable {
	return &ReassemblyTable{msgs: make(map[uint32]*inFlight)}
}

// Put добавляет фрагмент к ReassemblyTable
// Возвращает (assembled, true) если собрали сообщение собрано или (nil, false) в противном случае
func (t *ReassemblyTable) Put(hdr proto.TunnelHeader, data []byte) ([]byte, bool) {
	if hdr.FragTotal == 1 {
		out := make([]byte, len(data))
		copy(out, data)
		return out, true
	}

	if hdr.FragTotal == 0 || hdr.FragTotal > maxFragTotal {
		return nil, false
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	// Lazy GC
	t.evictStale(time.Now().Add(-maxEntryAge))

	msg, ok := t.msgs[hdr.MsgID]
	if !ok {
		msg = &inFlight{
			frags:     make([][]byte, hdr.FragTotal),
			total:     hdr.FragTotal,
			createdAt: time.Now(),
		}
		t.msgs[hdr.MsgID] = msg
	}

	// Защита от паники при обращении к несущ. индексу и от повторных фрагментов
	if hdr.FragIdx >= msg.total || msg.frags[hdr.FragIdx] != nil {
		return nil, false
	}

	chunk := make([]byte, len(data))
	copy(chunk, data)
	msg.frags[hdr.FragIdx] = chunk
	msg.received++

	if msg.received < msg.total {
		return nil, false
	}

	assembled := assembleFrags(msg.frags)
	delete(t.msgs, hdr.MsgID)
	return assembled, true
}

// ручная очистка
func (t *ReassemblyTable) GC(maxAge time.Duration) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.msgs) == 0 {
		return 0
	}
	before := len(t.msgs)
	t.evictStale(time.Now().Add(-maxAge))
	return before - len(t.msgs)
}

// Уже вызывается под t.mu
func (t *ReassemblyTable) evictStale(deadline time.Time) {
	for id, msg := range t.msgs {
		if msg.createdAt.Before(deadline) {
			delete(t.msgs, id)
		}
	}
}

func assembleFrags(frags [][]byte) []byte {
	total := 0
	for _, f := range frags {
		total += len(f)
	}
	out := make([]byte, 0, total)
	for _, f := range frags {
		out = append(out, f...)
	}
	return out
}
