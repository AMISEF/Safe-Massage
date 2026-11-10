// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

// Package store is the messenger server's persistence layer: one embedded
// bbolt database (accounts, usernames, mailboxes, attachment metadata) plus
// a directory of attachment files.
//
// What the server stores is deliberately little, and none of it is readable
// content: public keys, a username and display name per account, and opaque
// ciphertext waiting to be collected. There is no password column because
// there are no passwords — see internal/authproto.
package store

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrUsernameTaken = errors.New("username is taken")
	ErrExists        = errors.New("account already exists")
	ErrMailboxFull   = errors.New("recipient mailbox is full")
)

var (
	bucketUsers     = []byte("users")
	bucketUsernames = []byte("usernames")
	bucketMailbox   = []byte("mailbox")
	bucketMailstat  = []byte("mailstat")
	bucketBlobs     = []byte("blobs")
	bucketMeta      = []byte("meta")

	keySecret = []byte("server-secret")
)

// User is an account as the server knows it.
type User struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	// The two public keys the ID is derived from. Kept so clients can fetch
	// and re-check them; the ID alone already commits to both.
	IdentityPub  []byte `json:"identityPub"`
	DilithiumPub []byte `json:"dilithiumPub"`
	CreatedAt    int64  `json:"createdAt"`
	// SharePresence controls whether others may see this account online.
	SharePresence bool `json:"sharePresence"`
	// TokenEpoch is bumped to invalidate every token issued so far.
	TokenEpoch uint32 `json:"tokenEpoch"`
}

// Envelope is one opaque item waiting in a mailbox. Type distinguishes
// handshake offers, answers and messages for the client; the server does not
// interpret Body.
type Envelope struct {
	Seq  uint64
	From string
	Type uint8
	Time int64 // Unix milliseconds, server clock
	Body []byte
}

// BlobMeta describes a stored attachment.
type BlobMeta struct {
	Owner   string `json:"owner"`
	Size    int64  `json:"size"`
	Created int64  `json:"created"`
}

// Limits bounds what one mailbox may hold.
type Limits struct {
	MailboxMaxEnvelopes int
	MailboxMaxBytes     int64
}

// Store is safe for concurrent use.
type Store struct {
	db      *bolt.DB
	blobDir string
	limits  Limits
}

// Open opens (creating if needed) the database under dir.
func Open(dir string, limits Limits) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	blobDir := filepath.Join(dir, "blobs")
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		return nil, fmt.Errorf("create blob dir: %w", err)
	}
	db, err := bolt.Open(filepath.Join(dir, "safemassage.db"), 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{bucketUsers, bucketUsernames, bucketMailbox, bucketMailstat, bucketBlobs, bucketMeta} {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, blobDir: blobDir, limits: limits}, nil
}

// Close flushes and closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Secret returns the server's persistent 32-byte secret (used to
// authenticate tokens and challenges), creating it on first use.
func (s *Store) Secret() ([]byte, error) {
	var secret []byte
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketMeta)
		if v := b.Get(keySecret); len(v) == 32 {
			secret = append([]byte(nil), v...)
			return nil
		}
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return err
		}
		return b.Put(keySecret, secret)
	})
	return secret, err
}

// ── users ────────────────────────────────────────────────────────────────────

func usernameKey(name string) []byte { return []byte(strings.ToLower(name)) }

// CreateUser registers a new account. It fails with ErrExists if the ID is
// already registered and ErrUsernameTaken if the username is.
func (s *Store) CreateUser(u *User) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		users, names := tx.Bucket(bucketUsers), tx.Bucket(bucketUsernames)
		if users.Get([]byte(u.ID)) != nil {
			return ErrExists
		}
		if names.Get(usernameKey(u.Username)) != nil {
			return ErrUsernameTaken
		}
		data, err := json.Marshal(u)
		if err != nil {
			return err
		}
		if err := users.Put([]byte(u.ID), data); err != nil {
			return err
		}
		return names.Put(usernameKey(u.Username), []byte(u.ID))
	})
}

func getUser(tx *bolt.Tx, id string) (*User, error) {
	data := tx.Bucket(bucketUsers).Get([]byte(id))
	if data == nil {
		return nil, ErrNotFound
	}
	var u User
	if err := json.Unmarshal(data, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// User returns the account with the given ID.
func (s *Store) User(id string) (*User, error) {
	var u *User
	err := s.db.View(func(tx *bolt.Tx) (err error) {
		u, err = getUser(tx, id)
		return err
	})
	return u, err
}

// UserExists reports whether an account with this ID is registered.
func (s *Store) UserExists(id string) bool {
	found := false
	s.db.View(func(tx *bolt.Tx) error {
		found = tx.Bucket(bucketUsers).Get([]byte(id)) != nil
		return nil
	})
	return found
}

// UserByUsername resolves a username (case-insensitive).
func (s *Store) UserByUsername(name string) (*User, error) {
	var u *User
	err := s.db.View(func(tx *bolt.Tx) (err error) {
		id := tx.Bucket(bucketUsernames).Get(usernameKey(name))
		if id == nil {
			return ErrNotFound
		}
		u, err = getUser(tx, string(id))
		return err
	})
	return u, err
}

// UpdateUser applies fn to the account and stores the result. If fn changes
// the username, the index is moved atomically (ErrUsernameTaken on clash).
func (s *Store) UpdateUser(id string, fn func(*User) error) (*User, error) {
	var out *User
	err := s.db.Update(func(tx *bolt.Tx) error {
		u, err := getUser(tx, id)
		if err != nil {
			return err
		}
		oldName := u.Username
		if err := fn(u); err != nil {
			return err
		}
		u.ID = id // never changes
		names := tx.Bucket(bucketUsernames)
		if !bytes.Equal(usernameKey(oldName), usernameKey(u.Username)) {
			if names.Get(usernameKey(u.Username)) != nil {
				return ErrUsernameTaken
			}
			if err := names.Delete(usernameKey(oldName)); err != nil {
				return err
			}
			if err := names.Put(usernameKey(u.Username), []byte(id)); err != nil {
				return err
			}
		}
		data, err := json.Marshal(u)
		if err != nil {
			return err
		}
		out = u
		return tx.Bucket(bucketUsers).Put([]byte(id), data)
	})
	return out, err
}

// DeleteUser removes the account, its username and its mailbox.
func (s *Store) DeleteUser(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		u, err := getUser(tx, id)
		if err != nil {
			return err
		}
		if err := tx.Bucket(bucketUsernames).Delete(usernameKey(u.Username)); err != nil {
			return err
		}
		if err := tx.Bucket(bucketUsers).Delete([]byte(id)); err != nil {
			return err
		}
		if err := tx.Bucket(bucketMailstat).Delete([]byte(id)); err != nil {
			return err
		}
		mail := tx.Bucket(bucketMailbox)
		if mail.Bucket([]byte(id)) != nil {
			return mail.DeleteBucket([]byte(id))
		}
		return nil
	})
}

// SearchUsers returns up to limit accounts whose username starts with prefix.
func (s *Store) SearchUsers(prefix string, limit int) ([]*User, error) {
	var out []*User
	p := usernameKey(prefix)
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketUsernames).Cursor()
		for k, v := c.Seek(p); k != nil && bytes.HasPrefix(k, p) && len(out) < limit; k, v = c.Next() {
			u, err := getUser(tx, string(v))
			if err != nil {
				continue // index entry without an account: skip, do not fail the search
			}
			out = append(out, u)
		}
		return nil
	})
	return out, err
}

// CountUsers returns the number of registered accounts.
func (s *Store) CountUsers() int {
	n := 0
	s.db.View(func(tx *bolt.Tx) error {
		n = tx.Bucket(bucketUsers).Stats().KeyN
		return nil
	})
	return n
}

// ── mailbox ──────────────────────────────────────────────────────────────────

// Mailbox record layout: time[8] ‖ type[1] ‖ fromLen[1] ‖ from ‖ body.
func encodeEnvelope(e *Envelope) []byte {
	out := make([]byte, 0, 10+len(e.From)+len(e.Body))
	out = binary.BigEndian.AppendUint64(out, uint64(e.Time))
	out = append(out, e.Type, byte(len(e.From)))
	out = append(out, e.From...)
	return append(out, e.Body...)
}

func decodeEnvelope(seq uint64, data []byte) (*Envelope, error) {
	if len(data) < 10 || len(data) < 10+int(data[9]) {
		return nil, errors.New("corrupt mailbox record")
	}
	n := int(data[9])
	return &Envelope{
		Seq:  seq,
		Time: int64(binary.BigEndian.Uint64(data[:8])),
		Type: data[8],
		From: string(data[10 : 10+n]),
		Body: append([]byte(nil), data[10+n:]...),
	}, nil
}

func seqKey(seq uint64) []byte {
	var k [8]byte
	binary.BigEndian.PutUint64(k[:], seq)
	return k[:]
}

type mailStat struct{ count, bytes uint64 }

func readStat(b *bolt.Bucket, id string) mailStat {
	v := b.Get([]byte(id))
	if len(v) != 16 {
		return mailStat{}
	}
	return mailStat{binary.BigEndian.Uint64(v[:8]), binary.BigEndian.Uint64(v[8:])}
}

func writeStat(b *bolt.Bucket, id string, st mailStat) error {
	if st.count == 0 {
		return b.Delete([]byte(id))
	}
	var v [16]byte
	binary.BigEndian.PutUint64(v[:8], st.count)
	binary.BigEndian.PutUint64(v[8:], st.bytes)
	return b.Put([]byte(id), v[:])
}

// Enqueue appends an envelope to the recipient's mailbox. The recipient must
// be a registered account (ErrNotFound) with room left (ErrMailboxFull).
func (s *Store) Enqueue(to string, e *Envelope) (uint64, error) {
	if len(e.From) > 255 {
		return 0, errors.New("sender ID too long")
	}
	var seq uint64
	err := s.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(bucketUsers).Get([]byte(to)) == nil {
			return ErrNotFound
		}
		stats := tx.Bucket(bucketMailstat)
		st := readStat(stats, to)
		if int(st.count) >= s.limits.MailboxMaxEnvelopes ||
			int64(st.bytes)+int64(len(e.Body)) > s.limits.MailboxMaxBytes {
			return ErrMailboxFull
		}
		box, err := tx.Bucket(bucketMailbox).CreateBucketIfNotExists([]byte(to))
		if err != nil {
			return err
		}
		if seq, err = box.NextSequence(); err != nil {
			return err
		}
		if err := box.Put(seqKey(seq), encodeEnvelope(e)); err != nil {
			return err
		}
		st.count++
		st.bytes += uint64(len(e.Body))
		return writeStat(stats, to, st)
	})
	return seq, err
}

// Fetch returns envelopes with Seq > after, oldest first, stopping at
// maxCount items or once maxBytes of body has been collected (at least one
// envelope is always returned if any is waiting).
func (s *Store) Fetch(to string, after uint64, maxCount int, maxBytes int) ([]*Envelope, error) {
	var out []*Envelope
	err := s.db.View(func(tx *bolt.Tx) error {
		box := tx.Bucket(bucketMailbox).Bucket([]byte(to))
		if box == nil {
			return nil
		}
		total := 0
		c := box.Cursor()
		for k, v := c.Seek(seqKey(after + 1)); k != nil && len(out) < maxCount; k, v = c.Next() {
			e, err := decodeEnvelope(binary.BigEndian.Uint64(k), v)
			if err != nil {
				continue
			}
			if len(out) > 0 && total+len(e.Body) > maxBytes {
				break
			}
			total += len(e.Body)
			out = append(out, e)
		}
		return nil
	})
	return out, err
}

// Ack deletes every envelope with Seq <= upTo: the client has processed and
// persisted them.
func (s *Store) Ack(to string, upTo uint64) error {
	if upTo == 0 {
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		box := tx.Bucket(bucketMailbox).Bucket([]byte(to))
		if box == nil {
			return nil
		}
		stats := tx.Bucket(bucketMailstat)
		st := readStat(stats, to)
		// Re-seek to the head after every delete instead of calling Next on
		// a cursor that just deleted: that keeps the loop independent of how
		// the cursor is repositioned by a delete.
		c := box.Cursor()
		for k, v := c.First(); k != nil && binary.BigEndian.Uint64(k) <= upTo; k, v = c.First() {
			st = st.minus(v)
			if err := c.Delete(); err != nil {
				return err
			}
		}
		return writeStat(stats, to, st)
	})
}

func (st mailStat) minus(record []byte) mailStat {
	bodyLen := uint64(0)
	if len(record) >= 10 && len(record) >= 10+int(record[9]) {
		bodyLen = uint64(len(record) - 10 - int(record[9]))
	}
	if st.count > 0 {
		st.count--
	}
	if st.bytes >= bodyLen {
		st.bytes -= bodyLen
	} else {
		st.bytes = 0
	}
	return st
}

// ExpireEnvelopes deletes envelopes older than cutoff (Unix ms) from every
// mailbox and returns how many were removed.
func (s *Store) ExpireEnvelopes(cutoff int64) (int, error) {
	removed := 0
	err := s.db.Update(func(tx *bolt.Tx) error {
		mail, stats := tx.Bucket(bucketMailbox), tx.Bucket(bucketMailstat)
		// Collect the mailbox names first: a bucket must not be changed
		// while it is being iterated.
		var names [][]byte
		if err := mail.ForEachBucket(func(name []byte) error {
			names = append(names, append([]byte(nil), name...))
			return nil
		}); err != nil {
			return err
		}
		for _, name := range names {
			box := mail.Bucket(name)
			st := readStat(stats, string(name))
			c := box.Cursor()
			// Sequence order is arrival order, so stop at the first record
			// that is still fresh.
			for k, v := c.First(); k != nil; k, v = c.First() {
				if len(v) >= 8 && int64(binary.BigEndian.Uint64(v[:8])) >= cutoff {
					break
				}
				st = st.minus(v)
				if err := c.Delete(); err != nil {
					return err
				}
				removed++
			}
			if err := writeStat(stats, string(name), st); err != nil {
				return err
			}
		}
		return nil
	})
	return removed, err
}

// ── blobs ────────────────────────────────────────────────────────────────────

// NewBlobID returns a fresh unguessable blob ID (256 bits, hex).
func NewBlobID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ValidBlobID reports whether id has the shape NewBlobID produces. Checking
// it before touching the filesystem keeps request input out of file paths.
func ValidBlobID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (s *Store) blobPath(id string) string {
	return filepath.Join(s.blobDir, id[:2], id)
}

// PutBlob stores an attachment read from r (at most maxBytes; one byte more
// is an error) and returns its ID and size.
func (s *Store) PutBlob(owner string, r io.Reader, maxBytes int64) (string, int64, error) {
	id, err := NewBlobID()
	if err != nil {
		return "", 0, err
	}
	path := s.blobPath(id)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "upload-*")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(tmp.Name()) // no-op once renamed

	size, err := io.Copy(tmp, io.LimitReader(r, maxBytes+1))
	if err == nil && size > maxBytes {
		err = ErrBlobTooLarge
	}
	if err == nil && size == 0 {
		err = errors.New("empty upload")
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", 0, err
	}
	meta, _ := json.Marshal(BlobMeta{Owner: owner, Size: size, Created: time.Now().Unix()})
	err = s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketBlobs).Put([]byte(id), meta)
	})
	if err != nil {
		os.Remove(path)
		return "", 0, err
	}
	return id, size, nil
}

// ErrBlobTooLarge is returned by PutBlob when the upload exceeds the limit.
var ErrBlobTooLarge = errors.New("attachment is too large")

// OpenBlob opens a stored attachment for reading.
func (s *Store) OpenBlob(id string) (*os.File, *BlobMeta, error) {
	if !ValidBlobID(id) {
		return nil, nil, ErrNotFound
	}
	var meta BlobMeta
	err := s.db.View(func(tx *bolt.Tx) error {
		data := tx.Bucket(bucketBlobs).Get([]byte(id))
		if data == nil {
			return ErrNotFound
		}
		return json.Unmarshal(data, &meta)
	})
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(s.blobPath(id))
	if err != nil {
		return nil, nil, ErrNotFound
	}
	return f, &meta, nil
}

// ExpireBlobs deletes attachments created before cutoff (Unix seconds).
func (s *Store) ExpireBlobs(cutoff int64) (int, error) {
	var expired []string
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketBlobs)
		err := b.ForEach(func(k, v []byte) error {
			var meta BlobMeta
			if json.Unmarshal(v, &meta) != nil || meta.Created < cutoff {
				expired = append(expired, string(k))
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, id := range expired {
			if err := b.Delete([]byte(id)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, id := range expired {
		if ValidBlobID(id) {
			os.Remove(s.blobPath(id))
		}
	}
	return len(expired), nil
}
