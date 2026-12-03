package privvault

import (
	"bytes"
	"strings"
	"testing"
)

func TestVaultRoundTripAndBucketSizing(t *testing.T) {
	pass := []byte("correct-horse-battery-staple-99")
	small := []byte(`{"api_key":"sk-super-secret-value","model":"alias-1"}`)

	sealed, err := SealVault(pass, small)
	if err != nil {
		t.Fatalf("SealVault small: %v", err)
	}
	if len(sealed) != VaultBucketSize {
		t.Fatalf("sealed length = %d, want %d", len(sealed), VaultBucketSize)
	}
	if bytes.Contains(sealed, []byte("sk-super-secret-value")) ||
		bytes.Contains(sealed, []byte("api_key")) ||
		bytes.Contains(sealed, vaultMagic[:]) {
		t.Fatal("raw ciphertext leaked plaintext or magic header")
	}

	opened, err := OpenVault(pass, sealed)
	if err != nil {
		t.Fatalf("OpenVault small: %v", err)
	}
	if !bytes.Equal(opened, small) {
		t.Fatalf("opened = %q, want %q", opened, small)
	}

	// Larger payload spanning multiple 16 KiB buckets.
	large := []byte(`{"data":"` + strings.Repeat("A", VaultBucketSize+500) + `"}`)
	sealedLarge, err := SealVault(pass, large)
	if err != nil {
		t.Fatalf("SealVault large: %v", err)
	}
	if len(sealedLarge) != 2*VaultBucketSize {
		t.Fatalf("large sealed length = %d, want %d", len(sealedLarge), 2*VaultBucketSize)
	}
	openedLarge, err := OpenVault(pass, sealedLarge)
	if err != nil {
		t.Fatalf("OpenVault large: %v", err)
	}
	if !bytes.Equal(openedLarge, large) {
		t.Fatal("opened large payload mismatch")
	}
}

func TestVaultRejectsTamperWrongPassAndTruncation(t *testing.T) {
	pass := []byte("vault-passphrase")
	plain := []byte(`{"ok":true}`)
	sealed, err := SealVault(pass, plain)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := OpenVault([]byte("wrong-passphrase"), sealed); err == nil {
		t.Fatal("expected wrong passphrase to fail")
	}
	if _, err := OpenVault(nil, sealed); err == nil {
		t.Fatal("expected empty passphrase to fail")
	}
	if _, err := SealVault(nil, plain); err == nil {
		t.Fatal("expected SealVault with empty passphrase to fail")
	}

	for _, pos := range []int{0, 31, 32, 55, 56, len(sealed) / 2, len(sealed) - 1} {
		tampered := bytes.Clone(sealed)
		tampered[pos] ^= 0x01
		if _, err := OpenVault(pass, tampered); err == nil {
			t.Fatalf("bitflip at offset %d unexpectedly succeeded", pos)
		}
	}

	for _, cut := range []int{0, 10, 56, 79, len(sealed) - 1} {
		if _, err := OpenVault(pass, sealed[:cut]); err == nil {
			t.Fatalf("truncated blob of len %d unexpectedly succeeded", cut)
		}
	}
}

func TestZeroBytes(t *testing.T) {
	buf := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("buf[%d] = %d, want 0", i, b)
		}
	}
	ZeroBytes(nil)
}
