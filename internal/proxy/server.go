package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"

	socks5lib "github.com/things-go/go-socks5"
)

// ConnectFunc вызывается при каждом новом подключении к туннелю
type ConnectFunc func(streamID uint16, target string) net.Conn

type Server struct {
	addr      string
	nextID    atomic.Uint32
	onConnect ConnectFunc
	socks5    *socks5lib.Server
}

func New(addr string, onConnect ConnectFunc, localDNS bool) *Server {
	s := &Server{addr: addr, onConnect: onConnect}
	s.nextID.Store(1)
	opts := []socks5lib.Option{
		socks5lib.WithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn := onConnect(s.newStreamID(), addr)
			if conn == nil {
				return nil, errors.New("tunnel: failed to open stream for " + addr)
			}
			return conn, nil
		}),
	}
	if !localDNS {
		opts = append(opts, socks5lib.WithResolver(passthroughResolver{}))
	}
	s.socks5 = socks5lib.NewServer(opts...)
	return s
}

// passthroughResolver возвращает nil IP
type passthroughResolver struct{}

func (passthroughResolver) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	return ctx, nil, nil
}

func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	slog.Info("mixed proxy ready (SOCKS5 + HTTP CONNECT)", "addr", s.addr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				slog.Warn("proxy accept error", "err", err)
				continue
			}
		}
		go s.handle(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	var first [1]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		conn.Close()
		return
	}

	pc := &peekedConn{Conn: conn, peeked: first[0]}

	if first[0] == 0x05 {
		slog.Debug("proxy: SOCKS5", "remote", conn.RemoteAddr())
		if err := s.socks5.ServeConn(pc); err != nil {
			slog.Debug("proxy socks5 error", "err", err)
		}
		return
	}

	slog.Debug("proxy: HTTP CONNECT", "remote", conn.RemoteAddr())
	s.handleHTTP(pc)
}

func (s *Server) handleHTTP(conn net.Conn) {
	defer conn.Close()

	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method != http.MethodConnect {
		conn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")) //nolint:errcheck
		return
	}

	target := req.Host
	slog.Debug("http connect", "target", target)

	upstream := s.onConnect(s.newStreamID(), target)
	if upstream == nil {
		conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")) //nolint:errcheck
		return
	}
	defer upstream.Close()

	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() { io.Copy(upstream, br); done <- struct{}{} }()   //nolint:errcheck
	go func() { io.Copy(conn, upstream); done <- struct{}{} }() //nolint:errcheck
	<-done
}

func (s *Server) newStreamID() uint16 {
	for {
		if id := uint16(s.nextID.Add(1)); id != 0 {
			return id
		}
	}
}

// peekedConn нужен чтоб захватить первый байт
type peekedConn struct {
	net.Conn
	peeked byte
	used   bool
}

func (c *peekedConn) Read(b []byte) (int, error) {
	if !c.used && len(b) > 0 {
		b[0] = c.peeked
		c.used = true
		return 1, nil
	}
	return c.Conn.Read(b)
}
