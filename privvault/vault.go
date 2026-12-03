// Package privvault implements Stufe 1 (opaque Argon2id + XChaCha20-Poly1305
// padded secret vaults) and Stufe 2 (X25519 + HKDF-SHA256 blinded relay
// envelopes, authenticated chunked response streams, and HMAC-SHA256 ephemeral
// bearer tokens).
package privvault

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// VaultBucketSize is the fixed padding bucket size (16 KiB) for sealed
	// vault files so small configurations are indistinguishable by size.
	VaultBucketSize = 16384

	vaultSaltSize  = 32
	vaultNonceSize = chacha20poly1305.NonceSizeX // 24 bytes
	vaultTime      = 3
	vaultMemoryKiB = 64 * 1024
	vaultThreads   = 4
	vaultKeyLen    = chacha20poly1305.KeySize // 32 bytes
	vaultHeaderLen = 8                        // 4B magic + 4B uint32 BE payloadLen
	maxVaultPlain  = 64 << 20                 // 64 MiB defensive upper bound
)

var vaultMagic = [4]byte{0x41, 0x56, 0x01, 0x00}

// ZeroBytes overwrites sensitive byte slices in place with zeros.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// SealVault encrypts jsonBytes with Argon2id + XChaCha20-Poly1305 into an
// opaque blob padded to the smallest multiple of VaultBucketSize.
// Wire format: [32B salt][24B nonce][XChaCha20-Poly1305(magic||len||json||pad)+16B tag].
func SealVault(passphrase, jsonBytes []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("privvault: empty passphrase")
	}
	if len(jsonBytes) > maxVaultPlain || uint64(len(jsonBytes)) > math.MaxUint32 {
		return nil, errors.New("privvault: vault payload too large")
	}

	salt := make([]byte, vaultSaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("privvault: salt entropy: %w", err)
	}
	nonce := make([]byte, vaultNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("privvault: nonce entropy: %w", err)
	}

	key := argon2.IDKey(passphrase, salt, vaultTime, vaultMemoryKiB, vaultThreads, vaultKeyLen)
	defer ZeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("privvault: cipher init: %w", err)
	}

	totalOverhead := vaultSaltSize + vaultNonceSize + vaultHeaderLen + aead.Overhead()
	needed := totalOverhead + len(jsonBytes)
	bucketed := ((needed + VaultBucketSize - 1) / VaultBucketSize) * VaultBucketSize
	innerLen := bucketed - vaultSaltSize - vaultNonceSize - aead.Overhead()

	inner := make([]byte, innerLen)
	defer ZeroBytes(inner)
	copy(inner[:4], vaultMagic[:])
	binary.BigEndian.PutUint32(inner[4:8], uint32(len(jsonBytes)))
	copy(inner[8:8+len(jsonBytes)], jsonBytes)
	if pad := inner[8+len(jsonBytes):]; len(pad) > 0 {
		if _, err := io.ReadFull(rand.Reader, pad); err != nil {
			return nil, fmt.Errorf("privvault: padding entropy: %w", err)
		}
	}

	out := make([]byte, vaultSaltSize+vaultNonceSize, bucketed)
	copy(out[:vaultSaltSize], salt)
	copy(out[vaultSaltSize:vaultSaltSize+vaultNonceSize], nonce)
	out = aead.Seal(out, nonce, inner, nil)
	return out, nil
}

// OpenVault authenticates and decrypts a blob produced by SealVault.
func OpenVault(passphrase, blob []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("privvault: empty passphrase")
	}
	minLen := vaultSaltSize + vaultNonceSize + chacha20poly1305.Overhead + vaultHeaderLen
	if len(blob) < minLen {
		return nil, errors.New("privvault: vault blob truncated")
	}

	salt := blob[:vaultSaltSize]
	nonce := blob[vaultSaltSize : vaultSaltSize+vaultNonceSize]
	ciphertext := blob[vaultSaltSize+vaultNonceSize:]

	key := argon2.IDKey(passphrase, salt, vaultTime, vaultMemoryKiB, vaultThreads, vaultKeyLen)
	defer ZeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("privvault: cipher init: %w", err)
	}

	pt, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("privvault: vault decryption failed")
	}
	defer ZeroBytes(pt)

	if len(pt) < vaultHeaderLen || !bytes.Equal(pt[:4], vaultMagic[:]) {
		return nil, errors.New("privvault: invalid vault header")
	}
	payloadLen := binary.BigEndian.Uint32(pt[4:8])
	if uint64(payloadLen) > uint64(len(pt)-vaultHeaderLen) {
		return nil, errors.New("privvault: invalid vault payload length")
	}

	out := make([]byte, payloadLen)
	copy(out, pt[vaultHeaderLen:vaultHeaderLen+int(payloadLen)])
	return out, nil
}
