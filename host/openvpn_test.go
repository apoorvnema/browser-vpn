package main

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// On a PC without Docker, an OpenVPN connect must fail fast with a clear
// message, without trying to run anything.
func TestOpenVPNWithoutDocker(t *testing.T) {
	origLook, origPF := lookPath, programFilesDir
	defer func() { lookPath, programFilesDir = origLook, origPF }()
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	programFilesDir = func() string { return t.TempDir() }

	var statuses []string
	_, err := startOpenVPN(context.Background(), "client\nremote vpn.example 1194\n", "", "",
		func(s string) { statuses = append(statuses, s) }, func(string, error) {})
	if !errors.Is(err, errDockerMissing) {
		t.Fatalf("expected errDockerMissing, got %v", err)
	}
	if !strings.Contains(err.Error(), "https://www.docker.com/products/docker-desktop/") {
		t.Errorf("message should include the download link: %v", err)
	}
	for _, s := range statuses {
		if strings.Contains(s, "Starting Docker") {
			t.Errorf("should not try to start Docker Desktop when it isn't installed (status %q)", s)
		}
	}
}
