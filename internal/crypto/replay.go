package crypto

import (
	"errors"
	"sync"
)

var ErrReplay = errors.New("crypto: replayed packet")

// replayFilter реализует скользящее 64-битное окно для защиты от replay-атак
//
// Поле window: бит i соответствует nonce (max - i)
// Бит 0 (младший) = max, бит 63 = max-63.
// Nonce старее max-63 отвергаются как вышедшие из окна.
// Проверка делается после AEAD-Open
type replayFilter struct {
	mu     sync.Mutex
	max    uint64
	window uint64
	inited bool
}

// Ну как в WireGuard
// check возвращает true и обновляет окно, если nonce новый
// false — если nonce уже встречался вышел за границу
func (f *replayFilter) check(nonce uint64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	if !f.inited {
		f.max = nonce
		f.window = 1
		f.inited = true
		return true
	}

	if nonce+64 <= f.max {
		// Слишком старый — за левой границей окна.
		return false
	}

	if nonce <= f.max {
		// Внутри текущего окна - проверяем бит
		bit := f.max - nonce
		mask := uint64(1) << bit
		if f.window&mask != 0 {
			return false // уже видели
		}
		f.window |= mask
		return true
	}

	// nonce > max - сдвигаем окно вперёд.
	shift := nonce - f.max
	if shift >= 64 {
		f.window = 1
	} else {
		f.window = (f.window << shift) | 1
	}
	f.max = nonce
	return true
}
