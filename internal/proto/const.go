package proto

const (
	Magic           uint32 = 0x6D656F77
	Version         uint8  = 2
	HeaderSize             = 36
	MaxPayload             = 1500 - 20 - 8 - 1 - 8 - 8 - 16 - HeaderSize
	MaxMsgWindow           = 32
	ControlStreamID uint16 = 0
)

const (
	PacketTypeHS_Init   uint8 = 0
	PacketTypeHS_Resp   uint8 = 1
	PacketTypeTransport uint8 = 2
	PacketTypePlain     uint8 = 0xFF
)
