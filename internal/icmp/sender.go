package icmp

type Sender interface {
	Send(req SendRequest) bool
	Sent() int64
	Dropped() int64
}
