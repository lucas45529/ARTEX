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

func TestPrivateModeSecretKeyIsEphemeralInRAM(t *testing.T) {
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
	if activeSecretBox.Load() != nil || TrafficTraceKey() != nil {
		t.Fatal("WipeEphemeralSecret did not clear activeSecretBox/trafficTraceKey")
	}
}
