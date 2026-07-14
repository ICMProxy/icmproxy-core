package icmp

// Sealer шифрует transport-payload (TunnelHeader || data) для конкретного клиента.
// Возвращает nonce (счётчик отправки) и ciphertext+tag
type Sealer interface {
	Seal(clientID uint64, plaintext []byte) (nonce uint64, ciphertext []byte, ok bool)
}

// Opener расшифровывает transport-payload по clientID и nonce из конверта
type Opener interface {
	Open(clientID uint64, nonce uint64, ciphertext []byte) (plaintext []byte, ok bool)
}
