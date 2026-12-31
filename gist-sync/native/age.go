// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const maxAgeBackup = 64 << 20

func encryptAge(dst io.Writer, src io.Reader, recipient *age.X25519Recipient, armored bool) error {
	var wrap io.WriteCloser
	if armored {
		wrap = armor.NewWriter(dst)
		dst = wrap
	}
	w, err := age.Encrypt(dst, recipient)
	if err != nil {
		return err
	}
	n, err := io.Copy(w, io.LimitReader(src, maxAgeBackup+1))
	if err != nil {
		return err
	}
	if n > maxAgeBackup {
		return fail("plaintext_size_invalid")
	}
	if err = w.Close(); err == nil && armored {
		err = wrap.Close()
	}
	return err
}

type ageReader struct {
	ctx context.Context
	io.Reader
}

func (r ageReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

// age authenticates each chunk separately. Keep every byte private until the
// final chunk is authenticated too, including for large, truncated backups.
func decryptAge(ctx context.Context, src *bufio.Reader, key string, limit int64) ([]byte, error) {
	key = strings.TrimSpace(key)
	if !keyRE.MatchString(key) {
		return nil, fail("invalid_age_identity")
	}
	id, err := age.ParseX25519Identity(key)
	if err != nil {
		return nil, fail("age_decrypt_failed")
	}
	var ciphertext io.Reader = src
	if header, _ := src.Peek(len(armor.Header)); string(header) == armor.Header {
		ciphertext = armor.NewReader(src)
	}
	plain, err := age.Decrypt(ageReader{ctx, ciphertext}, id)
	if err != nil {
		return nil, fail("age_decrypt_failed")
	}
	data, err := io.ReadAll(io.LimitReader(plain, limit+1))
	if err != nil {
		return nil, fail("age_decrypt_failed")
	}
	if int64(len(data)) > limit {
		return nil, fail("plaintext_size_invalid")
	}
	return data, nil
}

func (a *App) decrypt(ctx context.Context, encrypted []byte, identity, work string) (string, error) {
	deadline, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	plain, err := decryptAge(deadline, bufio.NewReader(bytes.NewReader(encrypted)), identity, maxConfig)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if deadline.Err() != nil {
		return "", fail("age_decrypt_failed")
	}
	if err != nil {
		return "", err
	}
	if len(plain) == 0 {
		return "", fail("plaintext_size_invalid")
	}
	path := work + "/plain.yaml"
	if err = atomicWrite(path, plain, 0600); err != nil {
		return "", err
	}
	return path, nil
}

func ageCLI(args []string) int {
	var err error
	switch {
	case len(args) == 1 && args[0] == "version":
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, dep := range info.Deps {
				if dep.Path == "filippo.io/age" {
					fmt.Println("age", dep.Version)
					return 0
				}
			}
		}
	case len(args) == 1 && args[0] == "decrypt":
		in := bufio.NewReader(os.Stdin)
		line, readErr := in.ReadSlice('\n')
		if readErr == nil {
			var data []byte
			data, err = decryptAge(context.Background(), in, string(line), maxAgeBackup)
			if err == nil {
				_, err = os.Stdout.Write(data)
				if err == nil {
					return 0
				}
			}
		}
	case (len(args) == 2 || len(args) == 3 && args[1] == "--armor") && args[0] == "encrypt":
		recipient, parseErr := age.ParseX25519Recipient(args[len(args)-1])
		if parseErr != nil {
			fmt.Fprintln(os.Stderr, "age: invalid arguments")
			return 2
		}
		if encryptAge(os.Stdout, os.Stdin, recipient, len(args) == 3) == nil {
			return 0
		}
	default:
		fmt.Fprintln(os.Stderr, "age: invalid arguments")
		return 2
	}
	fmt.Fprintln(os.Stderr, "age: operation failed")
	return 1
}
