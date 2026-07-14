package icmptunnel

import "time"

type Status string

const (
	StatusDisconnected Status = "disconnected"
	StatusConnecting   Status = "connecting"
	StatusConnected    Status = "connected"
	StatusError        Status = "error"
)

type Config struct {
	Link        string
	SocksAddr   string
	LocalDNS    bool
	SystemProxy bool
	BypassList  []string
	Debug       bool
}

type StreamInfo struct {
	ID        uint16
	Target    string // "host:port"
	StartedAt time.Time
	TotalTx   uint64
	TotalRx   uint64
	RateTx    uint64
	RateRx    uint64
}

// Metrics - снапшот состояния туннеля для одного тика
type Metrics struct {
	Status  Status
	RTT     time.Duration
	TotalTx uint64
	TotalRx uint64
	RateTx  uint64
	RateRx  uint64
	Streams []StreamInfo
}
