package fragment

import (
	"ICMPTunnel/internal/proto"
	"math"
)

// Packet - готовый к отправке блок. Заголовок + данные
type Packet struct {
	Hdr  proto.TunnelHeader
	Data []byte
}

// Fragment разбивает данные на пакеты, каждый с максимальным payload в proto.MaxPayload
func Fragment(data []byte, base proto.TunnelHeader) []Packet {
	if len(data) == 0 {
		base.FragIdx = 0
		base.FragTotal = 1
		base.DataLen = 0
		return []Packet{{Hdr: base}}
	}

	mtu := proto.MaxPayload
	total := int(math.Ceil(float64(len(data)) / float64(mtu)))
	packets := make([]Packet, total)

	for i := range packets {
		start := i * mtu
		end := start + mtu
		if end > len(data) {
			end = len(data)
		}
		hdr := base
		hdr.FragIdx = uint16(i)
		hdr.FragTotal = uint16(total)
		hdr.DataLen = uint16(end - start)
		packets[i] = Packet{Hdr: hdr, Data: data[start:end]}
	}
	return packets
}
