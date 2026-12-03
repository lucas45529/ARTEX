package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/privvault"
)

func TestVaultCLIRejectsSecretFlagsAndMissingFDNonTTY(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "artex-vault")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build artex-vault: %v\n%s", err, out)
	}

	for _, args := range [][]string{
		{"encrypt", "--file", "x.json", "--passphrase", "secret"},
		{"encrypt", "--file", "x.json", "--passphrase=secret"},
		{"mint-token", "--secret=abc", "--alias", "m"},
		{"encrypt", "--file", "x.json"},
		{"decrypt", "--file", "x.json"},
	} {
		cmd := exec.Command(bin, args...)
		cmd.Stdin = bytes.NewReader(nil) // non-TTY
		err := cmd.Run()
		if err == nil {
			t.Fatalf("args %v unexpectedly succeeded", args)
		}
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 {
			t.Fatalf("args %v exit = %v, want exit code 2", args, err)
		}
	}
}

func TestVaultCLIEncryptDecryptKeygenAndMintToken(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "artex-vault")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build artex-vault: %v\n%s", err, out)
	}

	// keygen
	out, err := exec.Command(bin, "keygen").Output()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	var kp struct {
		PrivateKeyB64 string `json:"private_key_b64"`
		PublicKeyB64  string `json:"public_key_b64"`
	}
	if err := json.Unmarshal(out, &kp); err != nil {
		t.Fatalf("parse keygen: %v", err)
	}
	if _, err := privvault.ParsePrivateKey(kp.PrivateKeyB64); err != nil {
		t.Fatal(err)
	}
	if _, err := privvault.ParsePublicKey(kp.PublicKeyB64); err != nil {
		t.Fatal(err)
	}

	// encrypt + decrypt via --passphrase-fd 3
	target := filepath.Join(t.TempDir(), "relay.vault")
	orig := []byte(`{"aliases":{"fast":{"api_key":"sk-secret"}}}`)
	if err := os.WriteFile(target, orig, 0644); err != nil {
		t.Fatal(err)
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pw.WriteString("vault-pass-123\n")
	_ = pw.Close()

	encCmd := exec.Command(bin, "encrypt", "--file", target, "--passphrase-fd", "3")
	encCmd.ExtraFiles = []*os.File{pr}
	if out, err := encCmd.CombinedOutput(); err != nil {
		_ = pr.Close()
		t.Fatalf("encrypt: %v\n%s", err, out)
	}
	_ = pr.Close()

	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("encrypted vault mode = %o, want 0600", info.Mode().Perm())
	}
	encBytes, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if len(encBytes) != privvault.VaultBucketSize || bytes.Contains(encBytes, []byte("sk-secret")) {
		t.Fatalf("vault size=%d or leaked secret", len(encBytes))
	}

	pr2, pw2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pw2.WriteString("vault-pass-123\n")
	_ = pw2.Close()

	decCmd := exec.Command(bin, "decrypt", "--file", target, "--passphrase-fd", "3")
	decCmd.ExtraFiles = []*os.File{pr2}
	decOut, err := decCmd.Output()
	_ = pr2.Close()
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(decOut, orig) {
		t.Fatalf("decrypt mismatch: %q", decOut)
	}

	// mint-token via --secret-fd 3
	pr3, pw3, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pw3.WriteString("my-hmac-secret\n")
	_ = pw3.Close()
	tokCmd := exec.Command(bin, "mint-token", "--secret-fd", "3", "--alias", "fast", "--ttl", "30m")
	tokCmd.ExtraFiles = []*os.File{pr3}
	tokOut, err := tokCmd.Output()
	_ = pr3.Close()
	if err != nil {
		t.Fatalf("mint-token: %v", err)
	}
	tok := strings.TrimSpace(string(tokOut))
	if err := privvault.VerifyToken([]byte("my-hmac-secret"), tok, "fast", time.Now()); err != nil {
		t.Fatalf("VerifyToken minted token: %v", err)
	}
}
