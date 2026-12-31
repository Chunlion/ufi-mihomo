// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"os"
	"strings"
)

// Only an explicit save, under settings.lock, can create a device-local key.
func (a *App) identityCipher(create bool) (cipher.AEAD, error) {
	path := a.data() + "/identity.key"
	key, err := readFile(path, 32)
	if create && os.IsNotExist(err) {
		key = make([]byte, 32)
		if _, err = rand.Read(key); err != nil {
			return nil, err
		}
		if err = atomicWrite(path, key, 0600); err != nil {
			return nil, err
		}
	}
	if err != nil || len(key) != 32 {
		return nil, fail("age_identity_missing")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (a *App) saveIdentity(generation, identity string) error {
	gcm, err := a.identityCipher(true)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return err
	}
	data := gcm.Seal(nonce, nonce, []byte(identity), []byte(generation))
	return atomicWrite(a.data()+"/sources/"+generation+"/identity.enc", data, 0600)
}

func (a *App) identity(s Settings) (string, error) {
	if s.Deleted || !idRE.MatchString(s.Generation) {
		return "", fail("age_identity_missing")
	}
	dir := a.data() + "/sources/" + s.Generation
	data, err := readFile(dir+"/identity.enc", 512)
	if os.IsNotExist(err) {
		// Old installations remain readable. Never fall back on an authentication failure.
		data, err = readFile(dir+"/identity.txt", 512)
	} else if err == nil {
		gcm, err := a.identityCipher(false)
		if err != nil {
			return "", err
		}
		n := gcm.NonceSize()
		if len(data) < n+gcm.Overhead() {
			return "", fail("invalid_age_identity")
		}
		data, err = gcm.Open(nil, data[:n], data[n:], []byte(s.Generation))
		if err != nil {
			return "", fail("invalid_age_identity")
		}
	}
	if err != nil {
		return "", fail("age_identity_missing")
	}
	key := strings.TrimSpace(string(data))
	if !keyRE.MatchString(key) {
		return "", fail("invalid_age_identity")
	}
	return key, nil
}
