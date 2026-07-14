package scheduler

import (
	"context"
	"sync"
	"time"
)

const (
	fastInterval = 5 * time.Millisecond
	baseInterval = 50 * time.Millisecond
	deadTimeout  = 3 * time.Second
	backoffMult  = 1.5
)

type Scheduler struct {
	mu        sync.Mutex
	fast      bool
	lastReply time.Time
	onTick    func()
	onDead    func()
}

func New(onTick func(), onDead func()) *Scheduler {
	return &Scheduler{
		onTick:    onTick,
		onDead:    onDead,
		lastReply: time.Now(),
	}
}

func (s *Scheduler) SetFast() {
	s.mu.Lock()
	s.fast = true
	s.mu.Unlock()
}

func (s *Scheduler) TouchReply() {
	s.mu.Lock()
	s.lastReply = time.Now()
	s.mu.Unlock()
}

func (s *Scheduler) Run(ctx context.Context) {
	interval := fastInterval
	timer := time.NewTimer(interval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			s.mu.Lock()
			dead := time.Since(s.lastReply) > deadTimeout
			fast := s.fast
			s.fast = false
			s.mu.Unlock()

			if dead {
				s.onDead()
				return
			}

			s.onTick()

			if fast {
				interval = fastInterval
			} else {
				next := time.Duration(float64(interval) * backoffMult)
				if next > baseInterval {
					next = baseInterval
				}
				interval = next
			}
			timer.Reset(interval)
		}
	}
}
