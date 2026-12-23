package host

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// recordFile holds what a session needs to be adopted again after `tarra-link run` restarts while its tmux session
// lives on: its kind, agent, project and the TARRA_TOKEN the program inside still presents to the hook bridge.
const recordFile = "session.json"

// maxRecord bounds the record read back: it is a few hundred bytes.
const maxRecord = 4 << 10

type sessionRecord struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Agent     string `json:"agent,omitempty"`
	Project   string `json:"project,omitempty"`
	Token     string `json:"token"`
	CreatedAt int64  `json:"createdAt"`
}

// saveRecord writes s's record into its own folder of runDir with mode 0600: a new file created exclusively beside
// it, then renamed over the name, so a reader never sees half a record.
func saveRecord(runDir string, s *Session) error {
	dir := filepath.Join(runDir, s.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(sessionRecord{ID: s.ID, Kind: s.Kind, Agent: s.Agent, Project: s.Project, Token: s.Token, CreatedAt: s.CreatedAt})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".session-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, filepath.Join(dir, recordFile)); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// loadRecord reads the record of session id from runDir; nil when it is missing, not a plain file, too large,
// unreadable or names another session.
func loadRecord(runDir, id string) *sessionRecord {
	if runDir == "" {
		return nil
	}
	path := filepath.Join(runDir, id, recordFile)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxRecord {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err != nil || len(b) > maxRecord {
		return nil
	}
	var r sessionRecord
	if json.Unmarshal(b, &r) != nil || r.ID != id || r.Token == "" || (r.Kind != "shell" && r.Kind != "agent") {
		return nil
	}
	return &r
}
