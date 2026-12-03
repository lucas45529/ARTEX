package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type zeroCountConnector struct{}

func (zeroCountConnector) Connect(context.Context) (driver.Conn, error) { return zeroCountConn{}, nil }
func (zeroCountConnector) Driver() driver.Driver                        { return zeroCountDriver{} }

type zeroCountDriver struct{}

func (zeroCountDriver) Open(string) (driver.Conn, error) { return nil, errors.New("unused") }

type zeroCountConn struct{}

func (zeroCountConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (zeroCountConn) Close() error                        { return nil }
func (zeroCountConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }

func (zeroCountConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "SELECT ") && strings.Contains(query, "count(*)") {
		return &zeroCountRows{}, nil
	}
	return nil, errors.New("unexpected query in zeroCountConn: " + query)
}

type zeroCountRows struct{ done bool }

func (*zeroCountRows) Columns() []string { return []string{"count"} }
func (*zeroCountRows) Close() error      { return nil }
func (r *zeroCountRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = int64(0)
	return nil
}

func restoreSecretState(t *testing.T) {
	t.Helper()
	prevBox := activeSecretBox.Load()
	prevTrace := trafficTraceKey.Load()
	prevEphemeral := ephemeralSecret.Load()
	t.Cleanup(func() {
		activeSecretBox.Store(prevBox)
		trafficTraceKey.Store(prevTrace)
		ephemeralSecret.Store(prevEphemeral)
	})
}

func TestPrivateModeSecretKeyIsEphemeralInRAM(t *testing.T) {
	restoreSecretState(t)
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv(secretKeyEnv, "")

	sqlDB := sql.OpenDB(zeroCountConnector{})
	t.Cleanup(func() { _ = sqlDB.Close() })
	conn, err := sqlDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	missingKeyDir := filepath.Join(t.TempDir(), "ro-missing-keys")
	k1, err := loadSecretKey(context.Background(), conn, missingKeyDir)
	if err != nil {
		t.Fatalf("loadSecretKey in private mode failed: %v", err)
	}
	if len(k1) != 32 {
		t.Fatalf("len(k1)=%d want 32", len(k1))
	}
	if _, err := os.Stat(missingKeyDir); !os.IsNotExist(err) {
		t.Fatalf("private mode must not create keyDir, stat err=%v", err)
	}

	box, err := newSecretBox(k1)
	if err != nil {
		t.Fatal(err)
	}
	activeSecretBox.Store(box)
	sub := deriveSubKey(k1, trafficTraceDomain)
	trafficTraceKey.Store(&sub)
	WipeEphemeralSecret()
	if activeSecretBox.Load() != nil || trafficTraceKey.Load() != nil {
		t.Fatal("expected ephemeral keys cleared")
	}
}

type countConnector struct{ count int64 }

func (c countConnector) Connect(context.Context) (driver.Conn, error) { return countConn{count: c.count}, nil }
func (countConnector) Driver() driver.Driver                        { return zeroCountDriver{} }

type countConn struct{ count int64 }

func (countConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (countConn) Close() error                        { return nil }
func (countConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }

func (c countConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "SELECT ") && strings.Contains(query, "count(*)") {
		return &countRows{val: c.count}, nil
	}
	return nil, errors.New("unexpected query in countConn: " + query)
}

type countRows struct {
	val  int64
	done bool
}

func (*countRows) Columns() []string { return []string{"count"} }
func (*countRows) Close() error      { return nil }
func (r *countRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

func TestPrivateModeRefusesGeneratingKeyOverEncryptedBaseline(t *testing.T) {
	restoreSecretState(t)
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv(secretKeyEnv, "")

	sqlDB := sql.OpenDB(countConnector{count: 3})
	t.Cleanup(func() { _ = sqlDB.Close() })
	conn, err := sqlDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	missingKeyDir := filepath.Join(t.TempDir(), "missing-keys")
	if _, err := loadSecretKey(context.Background(), conn, missingKeyDir); err == nil || !strings.Contains(err.Error(), "refusing to generate a new key over encrypted data") {
		t.Fatalf("expected fail-closed refusal over encrypted baseline, got err=%v", err)
	}

	// Real encrypted baseline roundtrip when key IS supplied, and refusal after WipeEphemeralSecret.
	t.Setenv(secretKeyEnv, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	k, err := loadSecretKey(context.Background(), conn, missingKeyDir)
	if err != nil {
		t.Fatalf("loadSecretKey with ARTEX_SECRET_KEY in private mode failed: %v", err)
	}
	box, err := newSecretBox(k)
	if err != nil {
		t.Fatal(err)
	}
	activeSecretBox.Store(box)
	t.Cleanup(func() { activeSecretBox.Store(nil) })

	ct, err := box.encrypt(colLLMKey.aad(), "sk-encrypted-baseline")
	if err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(ct) || strings.Contains(ct, "sk-encrypted-baseline") {
		t.Fatalf("expected enc:v1: ciphertext without plaintext, got %q", ct)
	}
	pt, err := box.decrypt(colLLMKey.aad(), ct)
	if err != nil || pt != "sk-encrypted-baseline" {
		t.Fatalf("decrypt baseline = %q err=%v", pt, err)
	}
	WipeEphemeralSecret()
	if activeSecretBox.Load() != nil {
		t.Fatal("WipeEphemeralSecret did not clear activeSecretBox")
	}
}
