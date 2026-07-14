package crypto

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	mac1Prefix = "mac1----"
	mac1Size   = 16

	labelC2S = "icmptun c2s v1"
	labelS2C = "icmptun s2c v1"
)

var (
	ErrMAC1     = errors.New("crypto: MAC1 verification failed")
	ErrTooShort = errors.New("crypto: HS_Init payload too short")
)

type Session struct {
	send       cipher.AEAD
	recv       cipher.AEAD
	sendCtr    atomic.Uint64
	recvFilter replayFilter
}

func newSession(sendKey, recvKey []byte) (*Session, error) {
	send, err := chacha20poly1305.New(sendKey)
	if err != nil {
		return nil, err
	}
	recv, err := chacha20poly1305.New(recvKey)
	if err != nil {
		return nil, err
	}
	return &Session{send: send, recv: recv}, nil
}

// Seal шифрует plaintext, возвращая использованный nonce (счётчик) и ciphertext+tag
func (s *Session) Seal(plaintext []byte) (uint64, []byte) {
	n := s.sendCtr.Add(1) - 1
	var nb [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nb[4:], n)
	return n, s.send.Seal(nil, nb[:], plaintext, nil)
}

// Open расшифровывает ciphertext с nonce, прочитанным из конверта пакета
func (s *Session) Open(nonce uint64, ciphertext []byte) ([]byte, error) {
	var nb [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nb[4:], nonce)
	pt, err := s.recv.Open(nil, nb[:], ciphertext, nil)
	if err != nil {
		return nil, err
	}
	if !s.recvFilter.check(nonce) {
		return nil, ErrReplay
	}
	return pt, nil
}

type Manager struct {
	mu           sync.RWMutex
	sessions     map[uint64]*Session
	serverStatic noise.DHKey
	mac1Key      [32]byte
}

func NewManager(serverPriv, serverPub []byte) *Manager {
	m := &Manager{
		sessions: make(map[uint64]*Session),
	}
	if len(serverPriv) > 0 && len(serverPub) > 0 {
		m.serverStatic = noise.DHKey{
			Private: append([]byte(nil), serverPriv...),
			Public:  append([]byte(nil), serverPub...),
		}
		h := sha256.New()
		h.Write([]byte(mac1Prefix))
		h.Write(serverPub)
		copy(m.mac1Key[:], h.Sum(nil))
	}
	return m
}

// InitHS_Init строит payload HS_Init
// Возвращает payload = noiseMsg || MAC1 и состояние handshake для CompleteHS_Init
func InitHS_Init(clientPriv, clientPub, serverPub []byte) (payload []byte, hs *noise.HandshakeState, err error) {
	cs := cipherSuite()
	hs, err = noise.NewHandshakeState(noise.Config{
		CipherSuite:   cs,
		Pattern:       noise.HandshakeIK,
		Initiator:     true,
		StaticKeypair: noise.DHKey{Private: clientPriv, Public: clientPub},
		PeerStatic:    serverPub,
	})
	if err != nil {
		return nil, nil, err
	}
	noiseMsg, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, nil, err
	}
	mac1 := computeMAC1(serverPub, noiseMsg)
	return append(noiseMsg, mac1...), hs, nil
}

func CompleteHS_Init(hs *noise.HandshakeState, hsResp []byte) (*Session, error) {
	if _, _, _, err := hs.ReadMessage(nil, hsResp); err != nil {
		return nil, err
	}
	c2s, s2c, err := deriveKeys(hs.ChannelBinding())
	if err != nil {
		return nil, err
	}
	// клиент: отправляет c2s, принимает s2c
	return newSession(c2s, s2c)
}

func (m *Manager) HandleHS_Init(payload, expectedPub []byte) (hsResp []byte, sess *Session, err error) {
	if len(payload) <= mac1Size {
		return nil, nil, ErrTooShort
	}
	noiseMsg := payload[:len(payload)-mac1Size]
	mac1 := payload[len(payload)-mac1Size:]

	if !verifyMAC1(m.mac1Key[:], noiseMsg, mac1) {
		return nil, nil, ErrMAC1
	}

	cs := cipherSuite()
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cs,
		Pattern:       noise.HandshakeIK,
		Initiator:     false,
		StaticKeypair: m.serverStatic,
	})
	if err != nil {
		return nil, nil, err
	}

	if _, _, _, err = hs.ReadMessage(nil, noiseMsg); err != nil {
		return nil, nil, err
	}

	if !hmac.Equal(hs.PeerStatic(), expectedPub) {
		return nil, nil, errors.New("crypto: client pubkey mismatch")
	}

	resp, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, nil, err
	}

	c2s, s2c, err := deriveKeys(hs.ChannelBinding())
	if err != nil {
		return nil, nil, err
	}
	// сервер: отправляет s2c, принимает c2s
	sess, err = newSession(s2c, c2s)
	if err != nil {
		return nil, nil, err
	}
	return resp, sess, nil
}

func (m *Manager) Establish(clientID uint64, sess *Session) {
	m.mu.Lock()
	m.sessions[clientID] = sess
	m.mu.Unlock()
}

func (m *Manager) IsEstablished(clientID uint64) bool {
	m.mu.RLock()
	_, ok := m.sessions[clientID]
	m.mu.RUnlock()
	return ok
}

func (m *Manager) Remove(clientID uint64) {
	m.mu.Lock()
	delete(m.sessions, clientID)
	m.mu.Unlock()
}

// Seal/Open реализуют icmp.Sealer/icmp.Opener для сервера (ключ по clientID).

func (m *Manager) Seal(clientID uint64, plaintext []byte) (uint64, []byte, bool) {
	m.mu.RLock()
	sess := m.sessions[clientID]
	m.mu.RUnlock()
	if sess == nil {
		return 0, nil, false
	}
	nonce, ct := sess.Seal(plaintext)
	return nonce, ct, true
}

func (m *Manager) Open(clientID, nonce uint64, ciphertext []byte) ([]byte, bool) {
	m.mu.RLock()
	sess := m.sessions[clientID]
	m.mu.RUnlock()
	if sess == nil {
		return nil, false
	}
	pt, err := sess.Open(nonce, ciphertext)
	if err != nil {
		return nil, false
	}
	return pt, true
}

type SessionHolder struct {
	s atomic.Pointer[Session]
}

func (h *SessionHolder) Set(s *Session) { h.s.Store(s) }

func (h *SessionHolder) Seal(_ uint64, plaintext []byte) (uint64, []byte, bool) {
	s := h.s.Load()
	if s == nil {
		return 0, nil, false
	}
	nonce, ct := s.Seal(plaintext)
	return nonce, ct, true
}

func (h *SessionHolder) Open(_ uint64, nonce uint64, ciphertext []byte) ([]byte, bool) {
	s := h.s.Load()
	if s == nil {
		return nil, false
	}
	pt, err := s.Open(nonce, ciphertext)
	if err != nil {
		return nil, false
	}
	return pt, true
}

// deriveKeys разводит handshake hash в два направленных ключа (c2s, s2c)
func deriveKeys(channelBinding []byte) (c2s, s2c []byte, err error) {
	c2s = make([]byte, chacha20poly1305.KeySize)
	s2c = make([]byte, chacha20poly1305.KeySize)
	if _, err = io.ReadFull(hkdf.New(sha256.New, channelBinding, nil, []byte(labelC2S)), c2s); err != nil {
		return nil, nil, err
	}
	if _, err = io.ReadFull(hkdf.New(sha256.New, channelBinding, nil, []byte(labelS2C)), s2c); err != nil {
		return nil, nil, err
	}
	return c2s, s2c, nil
}

func cipherSuite() noise.CipherSuite {
	return noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
}

func computeMAC1(serverPub, msg []byte) []byte {
	key := deriveMac1Key(serverPub)
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)[:mac1Size]
}

func verifyMAC1(key, msg, tag []byte) bool {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	expected := h.Sum(nil)[:mac1Size]
	return hmac.Equal(expected, tag)
}

func deriveMac1Key(serverPub []byte) []byte {
	h := sha256.New()
	h.Write([]byte(mac1Prefix))
	h.Write(serverPub)
	return h.Sum(nil)
}
