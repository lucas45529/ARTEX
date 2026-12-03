package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/privvault"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	if hasForbiddenSecretFlag(args) {
		fmt.Fprintln(stderr, "error: secrets and passphrases must not be passed as CLI flags; use --passphrase-fd, --secret-fd, or --prompt")
		return 2
	}

	switch args[0] {
	case "encrypt":
		return runEncrypt(args[1:], stdin, stderr)
	case "decrypt":
		return runDecrypt(args[1:], stdin, stdout, stderr)
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "mint-token":
		return runMintToken(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: artex-vault <encrypt|decrypt|keygen|mint-token> [flags]")
}

func hasForbiddenSecretFlag(args []string) bool {
	for _, a := range args {
		name := a
		if strings.HasPrefix(name, "--") {
			name = name[2:]
		} else if strings.HasPrefix(name, "-") {
			name = name[1:]
		} else {
			continue
		}
		if idx := strings.IndexByte(name, '='); idx >= 0 {
			name = name[:idx]
		}
		switch strings.ToLower(name) {
		case "passphrase", "secret", "key", "token", "password":
			return true
		}
	}
	return false
}

const maxVaultPlaintextBytes = 16 << 20

func runEncrypt(args []string, stdin *os.File, stderr io.Writer) int {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "target encrypted vault file path")
	fromStdin := fs.Bool("stdin", false, "read plaintext from stdin instead of reading --file (requires --passphrase-fd > 0)")
	passFD := fs.Int("passphrase-fd", -1, "file descriptor to read passphrase from")
	prompt := fs.Bool("prompt", false, "prompt for passphrase on TTY")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*filePath) == "" {
		fmt.Fprintln(stderr, "error: --file is required")
		return 2
	}
	if *fromStdin && (*passFD <= 0 || *prompt) {
		fmt.Fprintln(stderr, "error: --stdin requires --passphrase-fd with fd > 0")
		return 2
	}
	if *passFD >= 0 && *prompt {
		fmt.Fprintln(stderr, "error: specify either --passphrase-fd or --prompt, not both")
		return 2
	}

	pass, code := readPassphrase(*passFD, *prompt, true, stdin, stderr)
	if code != 0 {
		return code
	}
	defer privvault.ZeroBytes(pass)

	var (
		plain []byte
		err   error
	)
	if *fromStdin {
		plain, err = io.ReadAll(io.LimitReader(stdin, maxVaultPlaintextBytes+1))
		if err != nil {
			privvault.ZeroBytes(plain)
			fmt.Fprintf(stderr, "error reading stdin plaintext: %v\n", err)
			return 1
		}
		if len(plain) > maxVaultPlaintextBytes {
			privvault.ZeroBytes(plain)
			fmt.Fprintln(stderr, "error: stdin plaintext exceeds maximum size")
			return 1
		}
	} else {
		plain, err = os.ReadFile(*filePath)
		if err != nil {
			fmt.Fprintf(stderr, "error reading file: %v\n", err)
			return 1
		}
	}
	defer privvault.ZeroBytes(plain)

	sealed, err := privvault.SealVault(pass, plain)
	if err != nil {
		fmt.Fprintf(stderr, "error encrypting vault: %v\n", err)
		return 1
	}

	if err := atomicWrite0600(*filePath, sealed); err != nil {
		fmt.Fprintf(stderr, "error writing encrypted vault: %v\n", err)
		return 1
	}

	readBack, err := os.ReadFile(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "error verifying encrypted vault: %v\n", err)
		return 1
	}
	verified, err := privvault.OpenVault(pass, readBack)
	if err != nil {
		fmt.Fprintf(stderr, "error verifying encrypted vault: %v\n", err)
		return 1
	}
	defer privvault.ZeroBytes(verified)
	if !bytes.Equal(verified, plain) {
		fmt.Fprintln(stderr, "error verifying encrypted vault: decrypted content mismatch")
		return 1
	}
	return 0
}

func runDecrypt(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "encrypted vault file to decrypt")
	passFD := fs.Int("passphrase-fd", -1, "file descriptor to read passphrase from")
	prompt := fs.Bool("prompt", false, "prompt for passphrase on TTY")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*filePath) == "" {
		fmt.Fprintln(stderr, "error: --file is required")
		return 2
	}
	if *passFD >= 0 && *prompt {
		fmt.Fprintln(stderr, "error: specify either --passphrase-fd or --prompt, not both")
		return 2
	}

	pass, code := readPassphrase(*passFD, *prompt, false, stdin, stderr)
	if code != 0 {
		return code
	}
	defer privvault.ZeroBytes(pass)

	blob, err := os.ReadFile(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "error reading vault: %v\n", err)
		return 1
	}
	plain, err := privvault.OpenVault(pass, blob)
	if err != nil {
		fmt.Fprintf(stderr, "error decrypting vault: %v\n", err)
		return 1
	}
	defer privvault.ZeroBytes(plain)

	if _, err := stdout.Write(plain); err != nil {
		fmt.Fprintf(stderr, "error writing output: %v\n", err)
		return 1
	}
	return 0
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "error: keygen takes no positional arguments")
		return 2
	}
	privB64, pubB64, err := privvault.GenerateKeypair()
	if err != nil {
		fmt.Fprintf(stderr, "error generating keypair: %v\n", err)
		return 1
	}
	out, err := json.MarshalIndent(struct {
		PrivateKeyB64 string `json:"private_key_b64"`
		PublicKeyB64  string `json:"public_key_b64"`
	}{
		PrivateKeyB64: privB64,
		PublicKeyB64:  pubB64,
	}, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "error encoding keypair: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, string(out))
	return 0
}

func runMintToken(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mint-token", flag.ContinueOnError)
	fs.SetOutput(stderr)
	secretFD := fs.Int("secret-fd", -1, "file descriptor to read HMAC secret from")
	alias := fs.String("alias", "", "model alias to bind the token to")
	ttl := fs.Duration("ttl", time.Hour, "token lifetime")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *secretFD < 0 || strings.TrimSpace(*alias) == "" {
		fmt.Fprintln(stderr, "error: --secret-fd and --alias are required")
		return 2
	}
	if *ttl <= 0 {
		fmt.Fprintln(stderr, "error: --ttl must be positive")
		return 2
	}

	secret, err := readFDTrimmed(*secretFD)
	if err != nil {
		fmt.Fprintf(stderr, "error reading secret fd: %v\n", err)
		return 2
	}
	defer privvault.ZeroBytes(secret)

	tok, err := privvault.MintToken(secret, *alias, *ttl)
	if err != nil {
		fmt.Fprintf(stderr, "error minting token: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, tok)
	return 0
}

func readPassphrase(passFD int, prompt bool, confirm bool, stdin *os.File, stderr io.Writer) ([]byte, int) {
	if passFD >= 0 {
		pass, err := readFDTrimmed(passFD)
		if err != nil {
			fmt.Fprintf(stderr, "error reading passphrase fd: %v\n", err)
			return nil, 2
		}
		if len(pass) == 0 {
			privvault.ZeroBytes(pass)
			fmt.Fprintln(stderr, "error: empty passphrase")
			return nil, 2
		}
		return pass, 0
	}

	isTTY := isTerminal(stdin)
	if !isTTY {
		fmt.Fprintln(stderr, "error: --passphrase-fd is required when stdin is not a TTY")
		return nil, 2
	}
	if !prompt {
		fmt.Fprintln(stderr, "error: specify --passphrase-fd or --prompt")
		return nil, 2
	}

	_, _ = fmt.Fprint(stderr, "Enter passphrase: ")
	p1, err := readPassword(stdin)
	_, _ = fmt.Fprintln(stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error reading passphrase: %v\n", err)
		return nil, 1
	}
	if len(p1) == 0 {
		privvault.ZeroBytes(p1)
		fmt.Fprintln(stderr, "error: empty passphrase")
		return nil, 2
	}
	if confirm {
		_, _ = fmt.Fprint(stderr, "Confirm passphrase: ")
		p2, err := readPassword(stdin)
		_, _ = fmt.Fprintln(stderr)
		if err != nil {
			privvault.ZeroBytes(p1)
			fmt.Fprintf(stderr, "error reading confirmation: %v\n", err)
			return nil, 1
		}
		defer privvault.ZeroBytes(p2)
		if !bytes.Equal(p1, p2) {
			privvault.ZeroBytes(p1)
			fmt.Fprintln(stderr, "error: passphrases do not match")
			return nil, 2
		}
	}
	return p1, 0
}

func readPasswordLine(f *os.File) ([]byte, error) {
	var buf [1]byte
	var out []byte
	for {
		n, err := f.Read(buf[:])
		if n > 0 {
			if buf[0] == '\n' {
				break
			}
			if buf[0] != '\r' {
				out = append(out, buf[0])
			}
			if len(out) >= 4096 {
				privvault.ZeroBytes(out)
				return nil, errors.New("passphrase too long")
			}
		}
		if err != nil {
			if err == io.EOF && len(out) > 0 {
				break
			}
			privvault.ZeroBytes(out)
			return nil, err
		}
	}
	return out, nil
}

func readFDTrimmed(fd int) ([]byte, error) {
	if fd < 0 {
		return nil, errors.New("invalid file descriptor")
	}
	f := os.NewFile(uintptr(fd), "fd")
	if f == nil {
		return nil, errors.New("unusable file descriptor")
	}
	if fd > 2 {
		defer f.Close()
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		privvault.ZeroBytes(raw)
		return nil, err
	}
	trimmed := bytes.TrimRight(raw, "\r\n")
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	privvault.ZeroBytes(raw)
	if len(out) == 0 {
		return nil, errors.New("empty secret")
	}
	return out, nil
}

func atomicWrite0600(target string, data []byte) error {
	if info, err := os.Lstat(target); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to write through symlink")
	}
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".artex-vault-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}
