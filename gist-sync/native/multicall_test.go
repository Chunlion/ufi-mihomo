package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestMulticallCLI(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	helperVersion := map[string]any{
		"ok": true, "version": "0.3.6", "goos": runtime.GOOS, "goarch": runtime.GOARCH,
		"commands": []any{"version", "snapshot", "clients", "network-status", "policy-read", "convert-subscription"},
	}
	gistVersion := map[string]any{
		"ok": true, "version": version, "goos": runtime.GOOS, "goarch": runtime.GOARCH,
		"goVersion": runtime.Version(), "protocol": float64(1),
	}
	for _, tc := range []struct {
		name  string
		entry string
		args  []string
		exit  int
		want  map[string]any
	}{
		{"kano-f50-helper", "", []string{"version"}, 0, helperVersion},
		{"kano-f50-helper-linux-arm64", "", []string{"version"}, 0, helperVersion},
		{"kano-f50-helper-amd64", "", []string{"version"}, 0, helperVersion},
		{"kano-gist-sync", "1", []string{"version"}, 0, helperVersion},
		{"kano-gist-sync", "0", []string{"version"}, 0, gistVersion},
		{"kano-gist-sync", "", []string{"version"}, 0, gistVersion},
		{"kano-f50-helper-other", "", []string{"version"}, 0, gistVersion},
		{"kano-f50-helper", "", nil, 1, map[string]any{"ok": false, "version": "0.3.6", "error": "missing command"}},
		{"kano-f50-helper", "", []string{"unknown"}, 1, map[string]any{"ok": false, "version": "0.3.6", "error": "unknown command: unknown"}},
		{"kano-gist-sync", "1", []string{"unknown"}, 1, map[string]any{"ok": false, "version": "0.3.6", "error": "unknown command: unknown"}},
		{"kano-gist-sync", "", nil, 2, map[string]any{"ok": false, "code": "missing_command"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := filepath.Join(t.TempDir(), tc.name)
			if err := os.Symlink(exe, link); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(link, tc.args...)
			cmd.Env = append(os.Environ(), "F50_TEST_INTEGRATION_CLI=1", "KANO_F50_HELPER_ENTRY="+tc.entry)
			out, err := cmd.Output()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.exit {
				t.Fatalf("exit %v, want %d: %v", cmd.ProcessState, tc.exit, err)
			}
			var got map[string]any
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("response %v, want %v", got, tc.want)
			}
		})
	}
}
