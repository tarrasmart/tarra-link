//go:build !windows

package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/store"
)

// On Windows the hook bridge is a named pipe and never creates the run folder (on Linux and macOS its socket does), so
// `run` wrote no status: `status` said "Running: no" and `send` refused while `run` held sessions. writeStatus
// makes the folder itself; status and send then see `run`.
func TestWriteStatusCreatesTheRunFolderAndStatusSeesRun(t *testing.T) {
	a, out := cli(t)
	runDir := a.Store.Path(store.RunDir)
	if _, err := os.Stat(runDir); !os.IsNotExist(err) {
		t.Fatalf("run folder exists before the test: %v", err)
	}
	n := &node{a: a, room: "joined"}
	n.writeStatus(nil)
	if _, err := os.Stat(filepath.Join(runDir, StatusFile)); err != nil {
		t.Fatalf("no status file after writeStatus: %v", err)
	}
	if !a.runAlive() {
		t.Fatal("send would say run isn't running right after run wrote its status")
	}
	_ = out
}

// Negative: a run folder that cannot be made (a file in its place) leaves no status, and send still says run isn't
// running instead of hanging.
func TestWriteStatusWithAnUnusableRunFolderLeavesRunNotAlive(t *testing.T) {
	a, _ := cli(t)
	if err := os.MkdirAll(a.Store.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.Store.Path(store.RunDir), []byte("not a folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	(&node{a: a, room: "joined"}).writeStatus(nil)
	if a.runAlive() {
		t.Fatal("runAlive true without a status file")
	}
}
