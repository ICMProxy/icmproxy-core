package scheduler

import (
	"sync"
	"time"

	"ICMPTunnel/internal/fragment"
)

const MaxRetx = 8

type retxEntry struct {
	packets   []fragment.Packet
	sentAt    time.Time
	retxCount uint8
}

type PendingRetx struct {
	MsgID   uint32
	Packets []fragment.Packet
	GaveUp  bool
}

type RetxBuffer struct {
	mu      sync.Mutex
	entries map[uint32]*retxEntry
}

func NewRetxBuffer() *RetxBuffer {
	return &RetxBuffer{entries: make(map[uint32]*retxEntry)}
}

// Store фиксирует первую отправку. Всегда сбрасывает retxCount в 0
func (b *RetxBuffer) Store(msgID uint32, packets []fragment.Packet) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries[msgID] = &retxEntry{packets: packets, sentAt: time.Now()}
}

func (b *RetxBuffer) TouchSentAt(msgID uint32) {
	b.mu.Lock()
	if e, ok := b.entries[msgID]; ok {
		e.sentAt = time.Now()
	}
	b.mu.Unlock()
}

// Ack снимает подтверждённые сообщения и возвращает количество освобождённых.
// Все msgID < nextACK считаются подтверждёнными; sackMask дополнительно помечает
// принятые msgID относительно nextACK
func (b *RetxBuffer) Ack(nextACK uint32, sackMask uint32) int {
	freed := 0
	b.mu.Lock()
	defer b.mu.Unlock()
	for msgID := range b.entries {
		if msgID < nextACK {
			delete(b.entries, msgID)
			freed++
			continue
		}
		offset := msgID - nextACK
		if offset < 32 && sackMask&(1<<offset) != 0 {
			delete(b.entries, msgID)
			freed++
		}
	}
	return freed
}

// Missing возвращает записи, у которых sentAt старше rto
func (b *RetxBuffer) Missing(rto time.Duration) []PendingRetx {
	deadline := time.Now().Add(-rto)
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []PendingRetx
	for msgID, e := range b.entries {
		if !e.sentAt.Before(deadline) {
			continue
		}
		if e.retxCount >= MaxRetx {
			delete(b.entries, msgID)
			out = append(out, PendingRetx{MsgID: msgID, Packets: e.packets, GaveUp: true})
		} else {
			e.retxCount++
			out = append(out, PendingRetx{MsgID: msgID, Packets: e.packets, GaveUp: false})
		}
	}
	return out
}
