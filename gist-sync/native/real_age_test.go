package main

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"
)

const realAge = "../../.cache/gist-sync/tools/age-amd64/age"
const realKeygen = "../../.cache/gist-sync/tools/age-amd64/age-keygen"

func newFixtureKey() string {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		panic(err)
	}
	return id.String()
}

func fixtureCipher(key string, plain []byte) []byte {
	id, err := age.ParseX25519Identity(key)
	if err != nil {
		panic(err)
	}
	var out bytes.Buffer
	if err = encryptAge(&out, bytes.NewReader(plain), id.Recipient(), false); err != nil {
		panic(err)
	}
	return out.Bytes()
}

func generatedIdentity(t *testing.T) (string, string) {
	t.Helper()
	raw, err := exec.Command(realKeygen).Output()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(realKeygen, "-y")
	cmd.Stdin = bytes.NewReader(raw)
	pub, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if _, err := age.ParseX25519Identity(line); err == nil {
			return line, strings.TrimSpace(string(pub))
		}
	}
	t.Fatal("age-keygen did not generate an X25519 identity")
	return "", ""
}
func encryptReal(t *testing.T, public string, plain []byte, armor bool) []byte {
	t.Helper()
	args := []string{"--encrypt", "--recipient", public}
	if armor {
		args = append(args, "--armor")
	}
	c := exec.Command(realAge, args...)
	c.Stdin = bytes.NewReader(plain)
	b, e := c.Output()
	if e != nil {
		t.Fatal(e)
	}
	return b
}

// A directory listing after return would miss an identity removed by defer.
func watchCreations(t *testing.T, dir string) func() []byte {
	t.Helper()
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	if _, err = syscall.InotifyAddWatch(fd, dir, syscall.IN_CREATE|syscall.IN_MOVED_TO); err != nil {
		t.Fatal(err)
	}
	return func() []byte {
		t.Helper()
		events := make([]byte, 4096)
		n, err := syscall.Read(fd, events)
		if err != nil {
			t.Fatal(err)
		}
		return events[:n]
	}
}

func TestRealAgeEndToEnd(t *testing.T) {
	if _, e := os.Stat(realAge); e != nil {
		t.Fatal("supplied genuine age test component missing")
	}
	a := fixture(t)
	key, pub := generatedIdentity(t)
	wrong, _ := generatedIdentity(t)
	plain := []byte("proxies: []\nrules:\n  - MATCH,DIRECT\n")
	for _, armor := range []bool{false, true} {
		name := "binary"
		if armor {
			name = "ASCII_Armor"
		}
		t.Run(name, func(t *testing.T) {
			cipher := encryptReal(t, pub, plain, armor)
			work, _ := a.newWork("real-age-")
			defer secureRemove(work)
			created := watchCreations(t, work)
			path, e := a.decrypt(context.Background(), cipher, key, work)
			if e != nil {
				t.Fatal(e)
			}
			got, _ := os.ReadFile(path)
			if !bytes.Equal(got, plain) {
				t.Fatal("plaintext mismatch")
			}
			if _, e = a.decrypt(context.Background(), cipher, wrong, work); code(e) != "age_decrypt_failed" {
				t.Fatal("wrong key", e)
			}
			broken := append([]byte(nil), cipher...)
			broken[len(broken)/2] ^= 1
			if _, e = a.decrypt(context.Background(), broken, key, work); e == nil {
				t.Fatal("corruption accepted")
			}
			if _, e = a.decrypt(context.Background(), cipher[:len(cipher)-32], key, work); e == nil {
				t.Fatal("truncation accepted")
			}
			events := created()
			if !bytes.Contains(events, []byte("plain.yaml")) || bytes.Contains(events, []byte("identity")) {
				t.Fatal("unexpected decryption work files")
			}
		})
	}
}

func TestRealAgeCompatibleVersion(t *testing.T) {
	a := fixture(t)
	key, pub := generatedIdentity(t)
	plain := []byte("proxies: []\nrules: [MATCH,DIRECT]\n")
	work, _ := a.newWork("compatible-age-")
	defer secureRemove(work)
	path, e := a.decrypt(context.Background(), encryptReal(t, pub, plain, false), key, work)
	if e != nil {
		t.Fatal(e)
	}
	got, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(got, plain) {
		t.Fatal("plaintext mismatch", e)
	}
	if exists(a.Root + "/Tools/age") {
		t.Fatal("built-in decryption must not require a separate program")
	}
	status, e := a.status(context.Background())
	if e != nil || status["ageReady"] != true {
		t.Fatal("compatible age not ready", e)
	}
}

func TestAgeCLI(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cli := func(input []byte, exit int, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(exe, append([]string{"age"}, args...)...)
		cmd.Env = append(os.Environ(), "F50_TEST_INTEGRATION_CLI=1")
		cmd.Stdin = bytes.NewReader(input)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != exit {
			t.Fatalf("unexpected age exit, want %d: %v", exit, err)
		}
		want := []string{"", "age: operation failed\n", "age: invalid arguments\n"}[exit]
		if stderr.String() != want || exit != 0 && len(out) != 0 {
			t.Fatal("unexpected age output or partial plaintext")
		}
		return out
	}
	key, pub := generatedIdentity(t)
	wrong, _ := generatedIdentity(t)
	plain := bytes.Repeat([]byte("backup: 'multi-chunk'\n"), 8192)
	if !bytes.HasPrefix(cli(nil, 0, "version"), []byte("age v")) {
		t.Fatal("missing built-in library version")
	}
	for _, armor := range []bool{false, true} {
		args := []string{"encrypt"}
		if armor {
			args = append(args, "--armor")
		}
		cipher := cli(plain, 0, append(args, pub)...)
		if bytes.HasPrefix(cipher, []byte("-----BEGIN AGE")) != armor {
			t.Fatal("wrong age output format")
		}
		file := filepath.Join(t.TempDir(), "backup.age")
		mustWrite(t, file, cipher, 0600)
		ref := exec.Command(realAge, "-d", "-i", "-", file)
		ref.Stdin = strings.NewReader(key + "\n")
		if got, err := ref.Output(); err != nil || !bytes.Equal(got, plain) {
			t.Fatal("official age could not read built-in ciphertext", err)
		}
		old := encryptReal(t, pub, plain, armor)
		if got := cli(append([]byte(key+"\n"), old...), 0, "decrypt"); !bytes.Equal(got, plain) {
			t.Fatal("old backup was not restored")
		}
		cli(append([]byte(key+"\n"), old[:len(old)-32]...), 1, "decrypt")
		cli(append([]byte(wrong+"\n"), old...), 1, "decrypt")
	}
	cli([]byte(key), 1, "decrypt")
	cli(nil, 2, "encrypt")
	cli(nil, 2, "encrypt", "invalid")
	cli(nil, 2, "decrypt", "--identity")
}

func TestAgeLimitsAndCancellation(t *testing.T) {
	a := fixture(t)
	work := t.TempDir()
	ctx := context.Background()
	for _, plain := range [][]byte{nil, make([]byte, maxConfig+1)} {
		if _, e := a.decrypt(ctx, fixtureCipher(fixtureKey, plain), fixtureKey, work); code(e) != "plaintext_size_invalid" {
			t.Fatal("invalid configuration size accepted", e)
		}
	}
	cipher := fixtureCipher(fixtureKey, []byte("backup"))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	expired, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer stop()
	for _, interrupted := range []context.Context{cancelled, expired} {
		if _, e := a.decrypt(interrupted, cipher, fixtureKey, work); e != interrupted.Err() {
			t.Fatal("interruption lost", e)
		}
	}
	if entries, err := os.ReadDir(work); err != nil || len(entries) != 0 {
		t.Fatal("failed decryption left files", err)
	}
}

func TestAgeIdentityErrorCodes(t *testing.T) {
	a := fixture(t)
	setRemote(a, fixtureKey, remoteConfig(1))
	for key, expected := range map[string]string{
		"invalid": "invalid_age_identity",
		"AGE-SECRET-KEY-1" + strings.Repeat("A", 58): "age_decrypt_failed",
		otherKey: "age_decrypt_failed",
	} {
		out, err := a.validateSave(context.Background(), Request{URL: goodURL, Identity: key}, false)
		if code(err) != expected || out.Saved || out.Decrypted {
			t.Fatalf("unexpected identity result: got %s, want %s", code(err), expected)
		}
	}
}
func TestRealAgeReencryptionNoEffectiveChange(t *testing.T) {
	a := fixture(t)
	key, pub := generatedIdentity(t)
	plain := remoteConfig(7)
	cipher := encryptReal(t, pub, plain, true)
	a.HTTPClient = doFunc(func(*http.Request) (*http.Response, error) { return response(200, string(cipher)), nil })
	out, e := a.validateSave(context.Background(), Request{URL: goodURL, Identity: key}, true)
	if e != nil || !out.OK {
		t.Fatal(out, e)
	}
	out, e = a.syncConfig(context.Background(), Request{}, false)
	if e != nil || !out.Written {
		t.Fatal(out, e)
	}
	first := out
	cipher = encryptReal(t, pub, plain, false)
	out, e = a.syncConfig(context.Background(), Request{}, false)
	if e != nil || out.Code != "up_to_date" || out.Written {
		t.Fatal(out, e)
	}
	if first.CipherHash == out.CipherHash || first.CandidateHash != out.CandidateHash {
		t.Fatal("reencryption effective hash handling")
	}
}
