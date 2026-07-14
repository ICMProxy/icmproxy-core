package icmp

import "net"

const rcvBufSize = 4 << 20 // 4MB

func OpenSocket(bindAddr string) (*net.IPConn, error) {
	conn, err := net.ListenPacket("ip4:icmp", bindAddr)
	if err != nil {
		return nil, err
	}
	ipConn := conn.(*net.IPConn)
	_ = ipConn.SetReadBuffer(rcvBufSize)
	return ipConn, nil
}
