//go:build unix

package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestExecEnvKeepsNoUpdateNotifier(t *testing.T) {
	if !executorEnvAllowed("NO_UPDATE_NOTIFIER") {
		t.Fatal("NO_UPDATE_NOTIFIER must be on executorEnvNames allowlist")
	}
	env := []string{
		"PATH=/usr/bin",
		"NO_UPDATE_NOTIFIER=1",
		"ARTEX_PG_DSN=postgres://artex:pw@postgres/artex",
	}
	got := strings.Join(executorEnv(env, nil), "|")
	want := "PATH=/usr/bin|NO_UPDATE_NOTIFIER=1"
	if got != want {
		t.Fatalf("executorEnv = %q, want %q", got, want)
	}
}

func TestExecPrivReadOnlyKeyDirPrivateMode(t *testing.T) {
	keyDir := t.TempDir()
	jwtPath := filepath.Join(keyDir, "jwt.key")
	secretPath := filepath.Join(keyDir, "secret.key")

	// jwt.key intentionally has unsafe permissions; private/ephemeral mode skips it.
	if err := os.WriteFile(jwtPath, []byte("jwt-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretPath, []byte("master-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(keyDir, 0o755) })

	ops := keyFileOps{
		expectedUID: uint32(os.Geteuid()),
		chown: func(path string) error {
			return &os.PathError{Op: "chown", Path: path, Err: unix.EROFS}
		},
		chmod: func(path string, mode os.FileMode) error {
			return &os.PathError{Op: "chmod", Path: path, Err: unix.EROFS}
		},
	}

	for _, envName := range []string{"ARTEX_PRIVATE_MODE", "ARTEX_EPHEMERAL_JWT"} {
		t.Run(envName, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", "")
			t.Setenv("ARTEX_EPHEMERAL_JWT", "")
			t.Setenv(envName, "1")

			if err := restrictKeyFiles(keyDir, ops); err != nil {
				t.Fatalf("restrictKeyFiles(%s=1) in read-only keyDir failed: %v", envName, err)
			}
		})
	}

	t.Run("non_private_mode_checks_jwt_key", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "")
		t.Setenv("ARTEX_EPHEMERAL_JWT", "")

		err := restrictKeyFiles(keyDir, ops)
		if err == nil {
			t.Fatal("expected unsafe jwt.key in non-private read-only keyDir to fail")
		}
		if !errors.Is(err, syscall.EROFS) {
			t.Fatalf("expected EROFS error, got: %v", err)
		}
	})
}

func TestExecPrivUnsafeSecretKeyFailsInROAndRWKeyDir(t *testing.T) {
	uid := uint32(os.Geteuid())

	t.Run("ro_keydir_unsafe_0644_hard_fails", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		keyDir := t.TempDir()
		secretPath := filepath.Join(keyDir, "secret.key")
		if err := os.WriteFile(secretPath, []byte("master-secret"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(keyDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(keyDir, 0o755) })

		ops := keyFileOps{
			expectedUID: uid,
			chown:       func(string) error { return nil },
			chmod: func(path string, _ os.FileMode) error {
				return &os.PathError{Op: "chmod", Path: path, Err: unix.EROFS}
			},
		}
		err := restrictKeyFiles(keyDir, ops)
		if err == nil {
			t.Fatal("unsafe 0644 secret.key in RO keyDir must hard-fail")
		}
		if !errors.Is(err, unix.EROFS) {
			t.Fatalf("expected EROFS error, got: %v", err)
		}
	})

	t.Run("rw_keydir_unsafe_0644_non_erofs_hard_fails", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		keyDir := t.TempDir()
		secretPath := filepath.Join(keyDir, "secret.key")
		if err := os.WriteFile(secretPath, []byte("master-secret"), 0o644); err != nil {
			t.Fatal(err)
		}

		ops := keyFileOps{
			expectedUID: uid,
			chown:       func(string) error { return nil },
			chmod: func(path string, _ os.FileMode) error {
				return &os.PathError{Op: "chmod", Path: path, Err: syscall.EPERM}
			},
		}
		if err := restrictKeyFiles(keyDir, ops); err == nil {
			t.Fatal("unsafe 0644 secret.key in RW keyDir with chmod error must hard-fail")
		}

		if os.Geteuid() != 0 {
			if err := restrictKeyFiles(keyDir, defaultKeyFileOps()); err == nil {
				t.Fatal("unsafe 0644 secret.key in RW keyDir with defaultKeyFileOps as non-root must hard-fail")
			}
		}
	})

	t.Run("ro_keydir_wrong_owner_hard_fails", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		keyDir := t.TempDir()
		secretPath := filepath.Join(keyDir, "secret.key")
		if err := os.WriteFile(secretPath, []byte("master-secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		ops := keyFileOps{
			expectedUID: uid + 1,
			chown: func(path string) error {
				return &os.PathError{Op: "chown", Path: path, Err: unix.EROFS}
			},
			chmod: func(path string, _ os.FileMode) error {
				return &os.PathError{Op: "chmod", Path: path, Err: unix.EROFS}
			},
		}
		if err := restrictKeyFiles(keyDir, ops); err == nil {
			t.Fatal("0600 secret.key with unexpected owner on EROFS must hard-fail")
		}
	})

	t.Run("non_erofs_error_on_strict_secret_key_hard_fails", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		keyDir := t.TempDir()
		secretPath := filepath.Join(keyDir, "secret.key")
		if err := os.WriteFile(secretPath, []byte("master-secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		ops := keyFileOps{
			expectedUID: uid,
			chown:       func(string) error { return nil },
			chmod: func(path string, _ os.FileMode) error {
				return &os.PathError{Op: "chmod", Path: path, Err: syscall.EACCES}
			},
		}
		if err := restrictKeyFiles(keyDir, ops); err == nil {
			t.Fatal("non-EROFS error on strict secret.key must hard-fail")
		}
	})
}
