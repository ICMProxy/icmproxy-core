package proto

const (
	FlagSYN  uint8 = 0x01 // Открытие tcp стрима
	FlagFIN  uint8 = 0x02 // Закрытие tcp стрима
	FlagRST  uint8 = 0x04 // Жёсткий сброс
	FlagKA   uint8 = 0x08 // keepalive, чек что в сети
	FlagMORE uint8 = 0x10 // У сервера есть неотправленные пакеты
	FlagRETX uint8 = 0x20 // пакет является ретрансмиссией
	FlagACK  uint8 = 0x40 // NextACK + SACKMask, чтобы ставить в приоритет потерянные пакеты
	FlagBYE  uint8 = 0x80 // graceful teardown сессии: закрыть все стримы и TCP
)
