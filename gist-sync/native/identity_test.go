package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

func TestSavedIdentityProtection(t *testing.T) {
	a := fixture(t)
	saveFixture(t, a)
	s, key, err := a.snapshot()
	if err != nil || key != fixtureKey {
		t.Fatal("cannot read persisted identity", err)
	}
	dir := a.data() + "/sources/" + s.Generation
	master := a.data() + "/identity.key"
	encrypted := dir + "/identity.enc"
	if exists(dir + "/identity.txt") {
		t.Fatal("save left a plaintext identity")
	}
	for _, path := range []string{master, encrypted} {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("unexpected identity permissions", err)
		}
	}
	data, err := os.ReadFile(encrypted)
	if err != nil || len(data) == 0 || bytes.Contains(data, []byte(fixtureKey)) {
		t.Fatal("missing or unprotected identity", err)
	}
	data[len(data)-1] ^= 1
	mustWrite(t, encrypted, data, 0600)
	if _, err := a.identity(s); code(err) != "invalid_age_identity" {
		t.Fatal("tampered identity accepted", err)
	}
	if err := os.Remove(master); err != nil {
		t.Fatal(err)
	}
	if _, err := a.identity(s); code(err) != "age_identity_missing" || exists(master) {
		t.Fatal("read regenerated a missing protection key", err)
	}
}

func TestLegacyIdentityMigration(t *testing.T) {
	a := fixture(t)
	ctx := context.Background()
	legacy := Settings{Generation: nonce(), Version: 1, URL: goodURL, IntervalHours: 6}
	dir := a.data() + "/sources/" + legacy.Generation
	if err := privateDir(dir); err != nil {
		t.Fatal(err)
	}
	// Reproduce a previous release's saved state, before running the new code.
	mustWrite(t, dir+"/identity.txt", []byte(fixtureKey+"\n"), 0600)
	mustWrite(t, a.settingsPath(), jsonBytes(legacy), 0600)
	if _, key, err := a.snapshot(); err != nil || key != fixtureKey || exists(a.data()+"/identity.key") {
		t.Fatal("legacy read changed saved state", err)
	}
	out, err := a.validateSave(ctx, Request{URL: goodURL}, true)
	if err != nil || !out.Saved || out.Generation != legacy.Generation || exists(dir+"/identity.txt") {
		t.Fatal("explicit save did not migrate the legacy identity", err)
	}
	if _, key, err := a.snapshot(); err != nil || key != fixtureKey {
		t.Fatal("migrated identity no longer readable", err)
	}
	if _, err := a.deleteSettings(ctx); err != nil || exists(dir) || exists(a.data()+"/identity.key") {
		t.Fatal("identity material survived deletion", err)
	}
}

func TestWorkerPrivateRequestPipe(t *testing.T) {
	a := processFixture(t)
	ctx := context.Background()
	if err := a.worker(ctx, nonce(), "save"); code(err) != "invalid_job" {
		t.Fatal("accepted a worker without a queued job", err)
	}
	// Exercise a request larger than typical small pipe buffers.
	created := watchCreations(t, a.data()+"/jobs")
	req := Request{URL: goodURL, Identity: strings.Repeat(" ", 12000) + otherKey}
	id, err := a.dispatchRequest(ctx, "save", req)
	if err != nil {
		t.Fatal(err)
	}
	job := waitJob(t, a, id)
	if !job.Result.OK || !job.Result.Saved {
		t.Fatal("worker did not consume the private request", job.Result.Code)
	}
	events := created()
	if !bytes.Contains(events, []byte(id+".json")) || bytes.Contains(events, []byte(".request")) {
		t.Fatal("expected a job receipt without a request file")
	}
	if _, key, err := a.snapshot(); err != nil || key != otherKey {
		t.Fatal("worker did not receive complete identity", err)
	}
	if err := a.worker(ctx, id, "save"); code(err) != "invalid_job" {
		t.Fatal("accepted a completed worker job", err)
	}
}
