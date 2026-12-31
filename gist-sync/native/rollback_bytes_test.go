package main

import (
	"bytes"
	"context"
	"os"
	"testing"
)

func TestFailedSyncRestoresOriginalBytes(t *testing.T) {
	yq := os.Getenv("F50_TEST_YQ")
	if yq == "" {
		t.Skip("requires a real yq binary")
	}
	a := fixture(t)
	copyFixture(t, yq, a.Root+"/Tools/yq_linux_arm64")
	if core := os.Getenv("F50_TEST_MIHOMO"); core != "" {
		copyFixture(t, core, a.Root+"/Proxy/Clash.Core")
	}

	// Fingerprints compare parsed YAML and cannot detect formatting changes.
	config := []byte("\ufeff# local preferences\r\nmode: 'rule'\r\nx-note: 'don''t reformat: #1'\r\nrules: [\"MATCH,DIRECT\"]")
	source := []byte("KANO_CONFIG_SOURCE=template.yaml\r\n# original source")
	mustWrite(t, a.cfg(), config, 0600)
	mustWrite(t, a.source(), source, 0600)
	saveFixture(t, a)

	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	a.Hook = func(point string) error {
		if point != "after_commit" {
			return nil
		}
		if bytes.Equal(read(a.cfg()), config) || bytes.Equal(read(a.source()), source) {
			t.Fatal("expected both files to be replaced before rollback")
		}
		return fail("injected_after_commit")
	}
	out, err := a.syncConfig(context.Background(), Request{}, false)
	if code(err) != "injected_after_commit" || !out.Written || out.OK || out.Warning != "old_config_restored" {
		t.Fatalf("unexpected rollback: error=%s written=%t ok=%t warning=%s", code(err), out.Written, out.OK, out.Warning)
	}
	if !bytes.Equal(read(a.cfg()), config) {
		t.Error("rollback changed original YAML bytes")
	}
	if !bytes.Equal(read(a.source()), source) {
		t.Error("rollback changed original source bytes")
	}
	if exists(a.journalDir()) || exists(a.cfg()+".kano_tx") {
		t.Error("successful rollback left a pending transaction")
	}
}

func TestRollbackKeepsSnapshotOnByteMismatch(t *testing.T) {
	a := fixture(t)
	saveFixture(t, a)
	original, err := os.ReadFile(a.cfg())
	if err != nil {
		t.Fatal(err)
	}
	a.Hook = func(point string) error {
		if point == "after_commit" {
			return fail("injected_after_commit")
		}
		// Simulate a commit script that reformats only the restore copy.
		stage := a.journalDir() + "/restore.yaml"
		if point == "commit" && exists(stage) {
			mustWrite(t, stage, append(original, '\n'), 0600)
		}
		return nil
	}
	out, err := a.syncConfig(context.Background(), Request{}, false)
	if code(err) != "injected_after_commit" || out.OK || out.Warning != "rollback_verification_failed" {
		t.Fatalf("unexpected rollback: error=%s ok=%t warning=%s", code(err), out.OK, out.Warning)
	}
	snapshot, err := os.ReadFile(a.journalDir() + "/config.yaml")
	if err != nil || !bytes.Equal(snapshot, original) {
		t.Fatal("original recovery snapshot was lost", err)
	}
}
