//go:build windows

package icmp

func normalizeRecv(buf []byte) []byte {
	if len(buf) < 20 || buf[0]>>4 != 4 {
		return buf
	}
	ihl := int(buf[0]&0x0F) * 4
	if ihl < 20 || ihl > len(buf) {
		return buf
	}
	return buf[ihl:]
}
