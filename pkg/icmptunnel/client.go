package icmptunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"ICMPTunnel/internal/bypass"
	"ICMPTunnel/internal/session"
	"ICMPTunnel/internal/tunnel"
	"ICMPTunnel/pkg/keylink"
)

const (
	metricsInterval = time.Second
	errChanCap      = 16
)

type Client struct {
	cfg    Config
	bypass *bypass.Matcher

	statusVal atomic.Uint32

	connectedAt time.Time
	connMu      sync.Mutex

	// callback (регистрировать до Run)
	cbStatus  func(Status, error)
	cbMetrics func(Metrics)
	cbLog     func(level, msg string)
	errCh     chan error

	// внутр. тунель
	tun   *tunnel.ClientTunnel
	tunMu sync.RWMutex

	stopOnce sync.Once
	stopMu   sync.Mutex
	stopped  bool
	cancel   context.CancelFunc
}

const (
	sDisconnected uint32 = 0
	sConnecting   uint32 = 1
	sConnected    uint32 = 2
	sError        uint32 = 3
)

var statusStrings = [4]Status{StatusDisconnected, StatusConnecting, StatusConnected, StatusError}

func NewClient(cfg Config) (*Client, error) {
	if cfg.SocksAddr == "" {
		cfg.SocksAddr = "0.0.0.0:1080"
	}
	bm, err := bypass.New(cfg.BypassList)
	if err != nil {
		return nil, err
	}
	return &Client{
		cfg:    cfg,
		bypass: bm,
		errCh:  make(chan error, errChanCap),
	}, nil
}

func (c *Client) OnStatus(fn func(Status, error)) { c.cbStatus = fn }

func (c *Client) OnMetrics(fn func(Metrics)) { c.cbMetrics = fn }

func (c *Client) OnLog(fn func(level, msg string)) { c.cbLog = fn }

func (c *Client) Errors() <-chan error { return c.errCh }

func (c *Client) GetStatus() Status { return statusStrings[c.statusVal.Load()] }

func (c *Client) GetMetrics() Metrics { return c.collectMetrics() }

func (c *Client) GetStreams() []StreamInfo { return c.collectMetrics().Streams }

func (c *Client) UpdateBypassList(patterns []string) error {
	return c.bypass.Update(patterns)
}

// Stop инициирует graceful shutdown
func (c *Client) Stop() {
	c.stopOnce.Do(func() {
		c.stopMu.Lock()
		c.stopped = true
		cancel := c.cancel
		c.stopMu.Unlock()
		if cancel != nil {
			cancel()
		}
	})
}

func (c *Client) Run(parentCtx context.Context) error {
	ctx, cancel := context.WithCancel(parentCtx)
	c.stopMu.Lock()
	if c.stopped {
		c.stopMu.Unlock()
		cancel()
		c.setStatus(StatusDisconnected, nil)
		return nil
	}
	c.cancel = cancel
	c.stopMu.Unlock()
	defer func() {
		c.stopMu.Lock()
		c.cancel = nil
		c.stopMu.Unlock()
	}()

	clientID, clientPriv, serverPub, serverAddr, _, err := keylink.Parse(c.cfg.Link)
	if err != nil {
		return fmt.Errorf("link: %w", err)
	}
	serverIP, err := resolveIPAddr(ctx, serverAddr)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", serverAddr, err)
	}

	if c.cbLog != nil {
		prev := slog.Default()
		level := slog.LevelInfo
		if c.cfg.Debug {
			level = slog.LevelDebug
		}
		inner := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})
		slog.SetDefault(slog.New(&captureHandler{inner: inner, cb: c.cbLog}))
		defer slog.SetDefault(prev)
	}

	defer cancel()

	c.setStatus(StatusConnecting, nil)

	tun, err := tunnel.NewClientTunnel(
		serverIP, clientID, clientPriv, serverPub, c.cfg.SocksAddr,
		tunnel.ClientOptions{
			LocalDNS:    c.cfg.LocalDNS,
			SystemProxy: c.cfg.SystemProxy,
			OnConnected: func() {
				c.connMu.Lock()
				c.connectedAt = time.Now()
				c.connMu.Unlock()
				c.setStatus(StatusConnected, nil)
			},
			BypassMatch: c.bypass.Match,
		},
	)
	if err != nil {
		c.setStatus(StatusError, err)
		return err
	}

	c.tunMu.Lock()
	c.tun = tun
	c.tunMu.Unlock()

	metricsDone := make(chan struct{})
	go func() {
		defer close(metricsDone)
		c.metricsLoop(ctx)
	}()

	runErr := tun.Run(ctx)

	cancel()
	<-metricsDone

	c.tunMu.Lock()
	c.tun = nil
	c.tunMu.Unlock()

	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		c.setStatus(StatusError, runErr)
		c.pushError(runErr)
		return runErr
	}
	c.setStatus(StatusDisconnected, nil)
	return nil
}

func (c *Client) setStatus(s Status, err error) {
	var idx uint32
	switch s {
	case StatusConnecting:
		idx = sConnecting
	case StatusConnected:
		idx = sConnected
	case StatusError:
		idx = sError
	default:
		idx = sDisconnected
	}
	c.statusVal.Store(idx)
	if c.cbStatus != nil {
		c.cbStatus(s, err)
	}
}

func (c *Client) pushError(err error) {
	select {
	case c.errCh <- err:
	default:
	}
}

func (c *Client) metricsLoop(ctx context.Context) {
	ticker := time.NewTicker(metricsInterval)
	defer ticker.Stop()

	var prevTx, prevRx map[uint16]uint64

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if c.cbMetrics == nil {
				continue
			}
			m := c.collectMetrics()

			curTx := make(map[uint16]uint64, len(m.Streams))
			curRx := make(map[uint16]uint64, len(m.Streams))
			var totalDeltaTx, totalDeltaRx uint64

			for i := range m.Streams {
				st := &m.Streams[i]
				curTx[st.ID] = st.TotalTx
				curRx[st.ID] = st.TotalRx
				st.RateTx = st.TotalTx - prevTx[st.ID]
				st.RateRx = st.TotalRx - prevRx[st.ID]
				totalDeltaTx += st.RateTx
				totalDeltaRx += st.RateRx
			}
			m.RateTx = totalDeltaTx
			m.RateRx = totalDeltaRx
			prevTx = curTx
			prevRx = curRx

			c.cbMetrics(m)
		}
	}
}

func (c *Client) collectMetrics() Metrics {
	m := Metrics{Status: c.GetStatus()}

	c.tunMu.RLock()
	tun := c.tun
	c.tunMu.RUnlock()
	if tun == nil {
		return m
	}

	sess := tun.Session()
	m.RTT = sess.RTT.SRTT()

	// Байты из уже закрытых стримов хранятся в сессионных счётчиках.
	closedTx, closedRx := sess.ClosedStreamBytes()
	totalTx, totalRx := closedTx, closedRx

	sess.Range(func(st *session.Stream) bool {
		stats := st.Stats()
		m.Streams = append(m.Streams, StreamInfo{
			ID:        stats.ID,
			Target:    stats.Target,
			StartedAt: stats.StartedAt,
			TotalTx:   stats.TotalTx,
			TotalRx:   stats.TotalRx,
		})
		totalTx += stats.TotalTx
		totalRx += stats.TotalRx
		return true
	})

	m.TotalTx = totalTx
	m.TotalRx = totalRx
	return m
}

func resolveIPAddr(ctx context.Context, addr string) (net.IP, error) {
	if ip := net.ParseIP(addr); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return ip, nil
	}
	var resolver net.Resolver
	addrs, err := resolver.LookupHost(ctx, addr)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses for %q", addr)
	}
	ip := net.ParseIP(addrs[0])
	if v4 := ip.To4(); v4 != nil {
		return v4, nil
	}
	return ip, nil
}
