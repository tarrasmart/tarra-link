package host

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

// keptTerm is a terminal that outlives the connector, as a tmux session does.
type keptTerm struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func newKeptTerm() *keptTerm {
	r, w := io.Pipe()
	return &keptTerm{r: r, w: w}
}

func (k *keptTerm) Read(p []byte) (int, error)  { return k.r.Read(p) }
func (k *keptTerm) Write(p []byte) (int, error) { return len(p), nil }
func (k *keptTerm) Resize(uint16, uint16) error { return nil }
func (k *keptTerm) Signal(string) error         { return nil }
func (k *keptTerm) Stop(string) error           { return k.w.Close() }
func (k *keptTerm) Detach() error               { return nil }
func (k *keptTerm) Wait() int                   { return 0 }
func (k *keptTerm) SurvivesRestart() bool       { return true }
func (k *keptTerm) Refresh()                    {}

// keptBackend starts kept terminals and adopts the ones it started, as tmux does after a restart.
type keptBackend struct {
	started map[string]*keptTerm
}

func (b *keptBackend) Start(s Spec) (Term, error) {
	t := newKeptTerm()
	b.started[s.ID] = t
	return t, nil
}

func (b *keptBackend) Adopt(uint16, uint16) map[string]Term {
	out := map[string]Term{}
	for id := range b.started {
		out[id] = newKeptTerm()
	}
	return out
}

func (b *keptBackend) TmuxVersion() string { return "3.4" }

func TestAnAgentSessionKeepsItsTokenAcrossARestart(t *testing.T) {
	run := t.TempDir()
	backend := &keptBackend{started: map[string]*keptTerm{}}
	agents := func() []Agent { return []Agent{{ID: "claude", Argv: []string{"claude"}}} }
	first := &Host{Backend: backend, Agents: agents, RunDir: run, Clock: func() int64 { return 7 }}
	first.Start()
	s, err := first.StartSession("agent", "claude", "shop", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(run, s.ID, recordFile))
	if err != nil {
		t.Fatal(err)
	}
	if runtimeHasModes() && info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode %v, want 0600", info.Mode().Perm())
	}

	second := &Host{Backend: backend, Agents: agents, RunDir: run, Clock: func() int64 { return 99 }}
	second.Start()

	again, ok := second.SessionByToken(s.ID, s.Token)
	if !ok {
		t.Fatal("the agent's own token is refused after the restart")
	}
	if again.Kind != "agent" || again.Agent != "claude" || again.Project != "shop" || again.CreatedAt != 7 {
		t.Fatalf("adopted as %+v", again)
	}
}

func TestARecordThatIsALinkIsNotRead(t *testing.T) {
	run := t.TempDir()
	id := "s1"
	if err := os.MkdirAll(filepath.Join(run, id), 0o700); err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(t.TempDir(), "x.json")
	_ = os.WriteFile(elsewhere, []byte(`{"id":"s1","kind":"agent","token":"t"}`), 0o600)
	if err := os.Symlink(elsewhere, filepath.Join(run, id, recordFile)); err != nil {
		t.Skip("no symlinks here")
	}
	if loadRecord(run, id) != nil {
		t.Fatal("a linked record was read")
	}
}

// runtimeHasModes is false on Windows, where file modes are not POSIX.
func runtimeHasModes() bool { return os.PathSeparator == '/' }
