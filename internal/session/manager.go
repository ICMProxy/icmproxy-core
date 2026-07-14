package session

import (
	"context"
	"sync"
	"time"
)

type Manager struct {
	sessions sync.Map // unit64 - *ClientSession
}

func NewManager() *Manager {
	return &Manager{}
}

func (m *Manager) GetOrCreate(clientID uint64) *ClientSession {
	v, _ := m.sessions.LoadOrStore(clientID, NewClientSession(clientID))
	return v.(*ClientSession)
}

func (m *Manager) Get(clientID uint64) (*ClientSession, bool) {
	v, ok := m.sessions.Load(clientID)
	if !ok {
		return nil, false
	}
	return v.(*ClientSession), true
}

func (m *Manager) Delete(clientID uint64) {
	if v, ok := m.sessions.LoadAndDelete(clientID); ok {
		v.(*ClientSession).CloseAll()
	}
}

func (m *Manager) Range(fn func(*ClientSession)) {
	m.sessions.Range(func(_, v any) bool {
		fn(v.(*ClientSession))
		return true
	})
}

func (m *Manager) GC(ctx context.Context, timeout time.Duration) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.sessions.Range(func(k, v any) bool {
				s := v.(*ClientSession)
				if time.Since(s.LastSeen()) > timeout {
					m.sessions.Delete(k)
					s.CloseAll()
				} else {
					s.GCReassembly(30 * time.Second)
				}
				return true
			})
		}
	}
}
