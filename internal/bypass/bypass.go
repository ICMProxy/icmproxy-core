package bypass

import (
	"fmt"
	"net"
	"regexp"
	"sync"
)

type Matcher struct {
	mu       sync.RWMutex
	patterns []*regexp.Regexp
}

func New(patterns []string) (*Matcher, error) {
	m := &Matcher{}
	return m, m.Update(patterns)
}

// Update атомарно заменяет список паттернов
func (m *Matcher) Update(patterns []string) error {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		r, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("bypass: invalid regexp %q: %w", p, err)
		}
		compiled = append(compiled, r)
	}
	m.mu.Lock()
	m.patterns = compiled
	m.mu.Unlock()
	return nil
}

func (m *Matcher) Match(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.patterns {
		if r.MatchString(host) {
			return true
		}
	}
	return false
}
