package proto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
)

var (
	ErrBufferTooSmall = errors.New("proto: buffer too small")
	ErrInvalidMagic   = errors.New("proto: invalid magic")
)

type TunnelHeader struct {
	Magic     uint32
	Version   uint8
	ClientID  uint64
	StreamID  uint16
	MsgID     uint32
	FragIdx   uint16
	FragTotal uint16
	NextACK   uint32
	SACKMask  uint32
	WinSize   uint16
	Flags     uint8
	DataLen   uint16
}

func NewHeader(clientID uint64, streamID uint16) TunnelHeader {
	return TunnelHeader{
		Magic:     Magic,
		Version:   Version,
		ClientID:  clientID,
		StreamID:  streamID,
		FragTotal: 1,
	}
}

type sliceWriter []byte

func (s *sliceWriter) Write(p []byte) (int, error) {
	n := copy(*s, p)
	*s = (*s)[n:]
	return n, nil
}

func (h *TunnelHeader) Marshal(dst []byte) error {
	if len(dst) < HeaderSize {
		return ErrBufferTooSmall
	}
	w := sliceWriter(dst)
	return binary.Write(&w, binary.BigEndian, h)
}

func Unmarshal(src []byte) (TunnelHeader, error) {
	if len(src) < HeaderSize {
		return TunnelHeader{}, ErrBufferTooSmall
	}
	var h TunnelHeader
	if err := binary.Read(bytes.NewReader(src[:HeaderSize]), binary.BigEndian, &h); err != nil {
		return TunnelHeader{}, err
	}
	if h.Magic != Magic {
		return TunnelHeader{}, ErrInvalidMagic
	}
	return h, nil
}

func (h *TunnelHeader) HasFlag(f uint8) bool { return h.Flags&f != 0 }
func (h *TunnelHeader) SetFlag(f uint8)      { h.Flags |= f }
func (h *TunnelHeader) ClearFlag(f uint8)    { h.Flags &^= f }

func (h *TunnelHeader) FlagsString() string {
	pairs := []struct {
		f uint8
		s string
	}{
		{FlagSYN, "SYN"}, {FlagFIN, "FIN"}, {FlagRST, "RST"},
		{FlagKA, "KA"}, {FlagMORE, "MORE"}, {FlagRETX, "RETX"}, {FlagACK, "ACK"},
		{FlagBYE, "BYE"},
	}
	var parts []string
	for _, p := range pairs {
		if h.HasFlag(p.f) {
			parts = append(parts, p.s)
		}
	}
	if len(parts) == 0 {
		return "DATA"
	}
	return strings.Join(parts, "|")
}
