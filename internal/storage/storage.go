package storage

import (
	"crypto/ecdh"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

const KeySize = 32

var ErrNotFound = errors.New("storage: client not found")

type Client struct {
	ClientID  uint64
	PubKey    []byte // публичный ключ X25519 клиента
	Label     string
	RxTraffic uint64
	TxTraffic uint64
	CreatedAt time.Time
	LastConn  time.Time
}

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS clients (
			client_id  INTEGER PRIMARY KEY,
			pubkey     BLOB    NOT NULL,
			label      TEXT    NOT NULL DEFAULT '',
			rx_traffic INTEGER NOT NULL DEFAULT 0,
			tx_traffic INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			last_conn  INTEGER NOT NULL DEFAULT 0
		);
		CREATE TABLE IF NOT EXISTS meta (
			key   TEXT PRIMARY KEY,
			value BLOB NOT NULL
		);`); err != nil {
		return err
	}
	return s.ensureColumn("clients", "last_conn", "INTEGER NOT NULL DEFAULT 0")
}

func (s *Store) ensureColumn(table, col, decl string) error {
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid, notnull, pk int
			name, ctype      string
			dflt             sql.NullString
		)
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == col {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + col + ` ` + decl)
	return err
}

func (s *Store) CreateClient(label string) (c *Client, privKey []byte, err error) {
	clientID, err := randomClientID()
	if err != nil {
		return nil, nil, err
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pub := key.PublicKey().Bytes()
	now := time.Now()
	_, err = s.db.Exec(
		`INSERT INTO clients (client_id, pubkey, label, created_at) VALUES (?, ?, ?, ?)`,
		int64(clientID), pub, label, now.UnixNano(),
	)
	if err != nil {
		return nil, nil, err
	}
	return &Client{
		ClientID:  clientID,
		PubKey:    pub,
		Label:     label,
		CreatedAt: now,
	}, key.Bytes(), nil
}

func (s *Store) GetClient(clientID uint64) (*Client, error) {
	row := s.db.QueryRow(
		`SELECT pubkey, label, rx_traffic, tx_traffic, created_at, last_conn
		   FROM clients WHERE client_id = ?`, int64(clientID))

	var (
		pubkey              []byte
		label               string
		rx, tx              int64
		createdAt, lastConn int64
	)
	if err := row.Scan(&pubkey, &label, &rx, &tx, &createdAt, &lastConn); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &Client{
		ClientID:  clientID,
		PubKey:    pubkey,
		Label:     label,
		RxTraffic: uint64(rx),
		TxTraffic: uint64(tx),
		CreatedAt: nanoToTime(createdAt),
		LastConn:  nanoToTime(lastConn),
	}, nil
}

func (s *Store) ListClients() ([]Client, error) {
	rows, err := s.db.Query(
		`SELECT client_id, pubkey, label, rx_traffic, tx_traffic, created_at, last_conn
		   FROM clients ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Client
	for rows.Next() {
		var (
			id, rx, tx          int64
			createdAt, lastConn int64
			pubkey              []byte
			label               string
		)
		if err := rows.Scan(&id, &pubkey, &label, &rx, &tx, &createdAt, &lastConn); err != nil {
			return nil, err
		}
		out = append(out, Client{
			ClientID:  uint64(id),
			PubKey:    pubkey,
			Label:     label,
			RxTraffic: uint64(rx),
			TxTraffic: uint64(tx),
			CreatedAt: nanoToTime(createdAt),
			LastConn:  nanoToTime(lastConn),
		})
	}
	return out, rows.Err()
}

func (s *Store) DeleteClient(clientID uint64) error {
	res, err := s.db.Exec(`DELETE FROM clients WHERE client_id = ?`, int64(clientID))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) AddTraffic(clientID uint64, rx, tx uint64) error {
	_, err := s.db.Exec(
		`UPDATE clients
		    SET rx_traffic = rx_traffic + ?,
		        tx_traffic = tx_traffic + ?
		  WHERE client_id = ?`,
		int64(rx), int64(tx), int64(clientID),
	)
	return err
}

func (s *Store) TouchConnected(clientID uint64) error {
	_, err := s.db.Exec(
		`UPDATE clients SET last_conn = ? WHERE client_id = ?`,
		time.Now().UnixNano(), int64(clientID),
	)
	return err
}

func (s *Store) ServerKeys() (priv, pub []byte, err error) {
	priv, errPriv := s.getMeta("server_priv")
	pub, errPub := s.getMeta("server_pub")
	if errPriv == nil && errPub == nil {
		return priv, pub, nil
	}
	if !errors.Is(errPriv, ErrNotFound) && errPriv != nil {
		return nil, nil, errPriv
	}

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	priv, pub = key.Bytes(), key.PublicKey().Bytes()
	if err := s.setMeta("server_priv", priv); err != nil {
		return nil, nil, err
	}
	if err := s.setMeta("server_pub", pub); err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

func (s *Store) getMeta(key string) ([]byte, error) {
	var v []byte
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return v, err
}

func (s *Store) setMeta(key string, value []byte) error {
	_, err := s.db.Exec(
		`INSERT INTO meta (key, value) VALUES (?, ?)
		   ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func nanoToTime(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

func randomClientID() (uint64, error) {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		id := uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
			uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
		if id != 0 {
			return id, nil
		}
	}
}
