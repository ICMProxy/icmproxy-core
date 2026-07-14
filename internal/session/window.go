package session

import "sync/atomic"

const (
	MaxBatchCwnd     = 32
	InitialBatchCwnd = MaxBatchCwnd
)

// Лёгкий AIMD-регулятор скорости батчей
type SessionWindow struct {
	cwnd    atomic.Int64
	aiAccum atomic.Int64
}

func NewSessionWindow() *SessionWindow {
	w := &SessionWindow{}
	w.cwnd.Store(InitialBatchCwnd)
	return w
}

func (w *SessionWindow) Cwnd() int64 {
	v := w.cwnd.Load()
	if v < 1 {
		return 1
	}
	return v
}

func (w *SessionWindow) OnCongestion() {
	for {
		cur := w.cwnd.Load()
		next := cur / 2
		if next < 1 {
			next = 1
		}
		if w.cwnd.CompareAndSwap(cur, next) {
			w.aiAccum.Store(0)
			return
		}
	}
}

func (w *SessionWindow) OnAck(n int64) {
	cur := w.cwnd.Load()
	if cur >= MaxBatchCwnd {
		return
	}
	accum := w.aiAccum.Add(n)
	if accum >= cur {
		w.aiAccum.Add(-cur)
		if cur < MaxBatchCwnd {
			w.cwnd.CompareAndSwap(cur, cur+1)
		}
	}
}
