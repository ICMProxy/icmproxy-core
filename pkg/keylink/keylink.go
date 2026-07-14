// Package keylink собирает и разбирает ссылку подключения вида
//
//	icmptun://<base64url(clientID8 ‖ clientPriv32 ‖ serverPub32)>@<server_ip>#label
package keylink

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const Scheme = "icmptun"

const (
	keySize   = 32
	tokenSize = 8 + keySize*2
)

var (
	ErrScheme   = errors.New("keylink: неверная схема")
	ErrFormat   = errors.New("keylink: неверный формат")
	ErrKeyLen   = errors.New("keylink: неверная длина токена")
	ErrEndpoint = errors.New("keylink: пустой endpoint")
)

func Build(clientID uint64, clientPriv, serverPub []byte, endpoint, label string) (string, error) {
	if len(clientPriv) != keySize || len(serverPub) != keySize {
		return "", ErrKeyLen
	}
	if endpoint == "" {
		return "", ErrEndpoint
	}
	raw := make([]byte, 0, tokenSize)
	raw = binary.BigEndian.AppendUint64(raw, clientID)
	raw = append(raw, clientPriv...)
	raw = append(raw, serverPub...)
	tok := base64.RawURLEncoding.EncodeToString(raw)

	u := fmt.Sprintf("%s://%s@%s", Scheme, tok, endpoint)
	if label != "" {
		u += "#" + label
	}
	return u, nil
}

func Parse(s string) (clientID uint64, clientPriv, serverPub []byte, endpoint, label string, err error) {
	rest, ok := strings.CutPrefix(s, Scheme+"://")
	if !ok {
		err = ErrScheme
		return
	}

	if i := strings.IndexByte(rest, '#'); i >= 0 {
		label = rest[i+1:]
		rest = rest[:i]
	}

	at := strings.LastIndexByte(rest, '@')
	if at < 0 {
		err = ErrFormat
		return
	}
	tok, ep := rest[:at], rest[at+1:]
	if ep == "" {
		err = ErrEndpoint
		return
	}

	raw, decErr := base64.RawURLEncoding.DecodeString(tok)
	if decErr != nil {
		err = fmt.Errorf("keylink: base64: %w", decErr)
		return
	}
	if len(raw) != tokenSize {
		err = ErrKeyLen
		return
	}

	clientID = binary.BigEndian.Uint64(raw[:8])
	clientPriv = raw[8 : 8+keySize]
	serverPub = raw[8+keySize:]
	endpoint = ep
	return
}
