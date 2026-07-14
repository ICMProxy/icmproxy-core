package session

import (
	"io"
	"net"
	"time"
)

// StreamConn адаптирует *Stream под net.Conn
type StreamConn struct {
	stream   *Stream
	sess     *ClientSession
	streamID uint16
	readBuf  []byte
}

func NewStreamConn(s *Stream, sess *ClientSession) *StreamConn {
	return &StreamConn{stream: s, sess: sess, streamID: s.ID()}
}

func (c *StreamConn) Read(b []byte) (int, error) {
	for len(c.readBuf) == 0 {
		data, ok := <-c.stream.RxChan()
		if !ok {
			return 0, io.EOF
		}
		c.readBuf = data
	}
	n := copy(b, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *StreamConn) Write(b []byte) (int, error) {
	if c.stream.IsClosed() {
		return 0, io.ErrClosedPipe
	}
	buf := make([]byte, len(b))
	copy(buf, b)
	if !c.stream.Enqueue(buf) {
		return 0, io.ErrClosedPipe
	}
	return len(b), nil
}

func (c *StreamConn) Close() error {
	if c.sess != nil {
		c.sess.ShutdownStream(c.streamID, false)
	} else {
		c.stream.Close()
	}
	return nil
}

func (c *StreamConn) SetDeadline(_ time.Time) error      { return nil }
func (c *StreamConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *StreamConn) SetWriteDeadline(_ time.Time) error { return nil }

// LocalAddr возвращает *net.TCPAddr
func (c *StreamConn) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4zero, Port: 0} }
func (c *StreamConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4zero, Port: 0} }
