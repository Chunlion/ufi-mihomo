// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestControllerURL(t *testing.T) {
	for input, want := range map[string]string{
		":7788":               "http://127.0.0.1:7788",
		"0.0.0.0:7788":        "http://127.0.0.1:7788",
		"[::]:7788":           "http://127.0.0.1:7788",
		"127.0.0.1:9090":      "http://127.0.0.1:9090",
		"http://:9091":        "http://127.0.0.1:9091",
		"https://127.0.0.1:9": "https://127.0.0.1:9",
		"":                    fallbackControllerURL,
		"not-an-address":      fallbackControllerURL,
		"127.0.0.1:0":         fallbackControllerURL,
	} {
		if got := controllerURL(input); got != want {
			t.Fatalf("controllerURL(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestAPIUsesRuntimeController(t *testing.T) {
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = "http://" + r.Host + r.URL.String()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()
	dir := t.TempDir()
	for _, path := range []string{filepath.Join(dir, "Proxy"), filepath.Join(dir, "Tools")} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	config := filepath.Join(dir, "Proxy", "config.yaml")
	if err := os.WriteFile(config, []byte(`{"external-controller": "`+server.Listener.Addr().String()+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	yq := filepath.Join(dir, "Tools", "yq_linux_arm64")
	if err := os.WriteFile(yq, []byte("#!/bin/sh\nlast=\nfor arg do last=$arg; done\ncat $last\n"), 0700); err != nil {
		t.Fatal(err)
	}
	a := &App{Root: dir}
	if _, err := a.api(context.Background(), "fixture", "GET", "/configs", nil); err != nil {
		t.Fatal(err)
	}
	if got != server.URL+"/configs" {
		t.Fatalf("API target = %q", got)
	}
}
