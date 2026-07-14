package scheduler

import (
	"sync"
	"time"
)

const (
	minRTO     = 200 * time.Millisecond
	maxRTO     = 5 * time.Second
	initialRTO = 500 * time.Millisecond
)

// RTTEstimator реализует алгоритм RFC 6298 (EWMA)
type RTTEstimator struct {
	mu     sync.Mutex
	srtt   time.Duration
	rttvar time.Duration
	ready  bool
}

// Update добавляет новое измерение RTT
func (r *RTTEstimator) Update(sample time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.ready {
		r.srtt = sample
		r.rttvar = sample / 2
		r.ready = true
		return
	}

	// RFC 6298:
	// RTTVAR = 3/4 * RTTVAR + 1/4 * |SRTT - R|
	// SRTT   = 7/8 * SRTT   + 1/8 * R
	diff := r.srtt - sample
	if diff < 0 {
		diff = -diff
	}
	r.rttvar = (3*r.rttvar + diff) / 4
	r.srtt = (7*r.srtt + sample) / 8
}

func (r *RTTEstimator) RTO() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.ready {
		return initialRTO
	}

	rto := r.srtt + 4*r.rttvar
	if rto < minRTO {
		return minRTO
	}
	if rto > maxRTO {
		return maxRTO
	}
	return rto
}

func (r *RTTEstimator) SRTT() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.srtt
}
