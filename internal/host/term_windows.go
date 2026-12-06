//go:build windows

package host

import (
	"errors"
	"os"
	"sort"
	"sync"
	"syscall"
	"time"
	"unsafe"

	gopty "github.com/aymanbagabas/go-pty"
	"golang.org/x/sys/windows"
)

// WindowsBackend runs each session as a ConPTY child of the connector; it ends with the connector.
//
// Each session's program runs in a job object that kills its whole process tree when the session ends, when the
// connector closes it, and when the connector process dies (kill-on-close). When the program ends the pseudo console
// is closed, so its conhost.exe exits and the output reaches EOF: that is what ends the session.
type WindowsBackend struct{}

// NewBackend is the backend of this system.
func NewBackend() Backend { return WindowsBackend{} }

// TmuxVersion implements Backend: Windows has no tmux.
func (WindowsBackend) TmuxVersion() string { return "" }

// Adopt implements Backend: ConPTY sessions never outlive the connector.
func (WindowsBackend) Adopt(uint16, uint16) map[string]Term { return map[string]Term{} }

// stopWait bounds how long Stop waits for the program and its console to end.
const stopWait = 10 * time.Second

// Start implements Backend.
func (WindowsBackend) Start(s Spec) (Term, error) {
	p, err := gopty.New()
	if err != nil {
		return nil, err
	}
	cp, ok := p.(gopty.ConPty)
	if !ok {
		p.Close()
		return nil, errors.New("this Windows has no pseudo console")
	}
	if err := p.Resize(int(s.Cols), int(s.Rows)); err != nil {
		p.Close()
		return nil, err
	}
	job, err := killJob()
	if err != nil {
		p.Close()
		return nil, err
	}
	cmd := p.Command(s.Argv[0], s.Argv[1:]...)
	cmd.Dir = s.Dir
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	cmd.Env = os.Environ()
	for _, k := range keys {
		cmd.Env = append(cmd.Env, k+"="+s.Env[k])
	}
	// Suspended until it is in the job, so not even its first child escapes the job.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED}
	if err := cmd.Start(); err != nil {
		_ = windows.CloseHandle(job)
		p.Close()
		return nil, err
	}
	t := &conTerm{pty: cp, cmd: cmd, job: job, done: make(chan struct{}), exit: -1}
	if err := joinAndResume(job, uint32(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		// No reader yet: close the output first so the console never waits on a full pipe while it closes.
		t.closeOutput()
		t.end()
		return nil, err
	}
	go func() {
		_ = cmd.Wait()
		if cmd.ProcessState != nil {
			t.exit = cmd.ProcessState.ExitCode()
		}
		t.end()
		close(t.done)
	}()
	return t, nil
}

// killJob is a job object that kills every process in it when its last handle closes.
func killJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// joinAndResume puts the suspended process pid in job, then resumes its thread.
func joinAndResume(job windows.Handle, pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	err = windows.AssignProcessToJobObject(job, h)
	_ = windows.CloseHandle(h)
	if err != nil {
		return err
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	e := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	resumed := false
	for err = windows.Thread32First(snap, &e); err == nil; err = windows.Thread32Next(snap, &e) {
		if e.OwnerProcessID != pid {
			continue
		}
		th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, e.ThreadID)
		if err != nil {
			return err
		}
		_, err = windows.ResumeThread(th)
		_ = windows.CloseHandle(th)
		if err != nil {
			return err
		}
		resumed = true
	}
	if !resumed {
		return errors.New("the session's program has no thread to resume")
	}
	return nil
}

type conTerm struct {
	pty  gopty.ConPty
	cmd  *gopty.Cmd
	job  windows.Handle
	done chan struct{}
	exit int

	mu      sync.Mutex // guards closed and every use of the console handle
	closed  bool
	endOnce sync.Once
	outOnce sync.Once
}

// Read returns the console's output; at its end (the console closed) the pipe is closed too.
func (t *conTerm) Read(b []byte) (int, error) {
	n, err := t.pty.OutputPipe().Read(b)
	if err != nil {
		t.closeOutput()
	}
	return n, err
}

func (t *conTerm) Write(b []byte) (int, error) { return t.pty.InputPipe().Write(b) }

func (t *conTerm) Resize(cols, rows uint16) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errors.New("the session has ended")
	}
	return t.pty.Resize(int(cols), int(rows))
}

// Signal sends Ctrl+C for INT (ConPTY turns it into the console's interrupt); TERM ends the program and its tree.
func (t *conTerm) Signal(sig string) error {
	if sig == "INT" {
		_, err := t.Write([]byte{0x03})
		return err
	}
	return t.Stop("force")
}

// end kills the job's whole tree and closes the pseudo console (its conhost.exe exits, the output reaches EOF). It
// leaves the output pipe for the reader to drain to its end.
func (t *conTerm) end() {
	t.endOnce.Do(func() {
		_ = windows.TerminateJobObject(t.job, 1)
		_ = windows.CloseHandle(t.job)
		t.mu.Lock()
		t.closed = true
		windows.ClosePseudoConsole(windows.Handle(t.pty.Fd()))
		t.mu.Unlock()
		_ = t.pty.InputPipe().Close()
	})
}

func (t *conTerm) closeOutput() { t.outOnce.Do(func() { _ = t.pty.OutputPipe().Close() }) }

// Stop ends the program with its whole process tree and waits for it; a program that already ended is stopped.
// Windows has no polite TERM for a console program, so "stop" and "force" both end it at once.
func (t *conTerm) Stop(string) error {
	t.end()
	select {
	case <-t.done:
		return nil
	case <-time.After(stopWait):
		return errors.New("the session's program did not end within 10 seconds")
	}
}

// Detach ends the session: a ConPTY program cannot outlive the connector.
func (t *conTerm) Detach() error {
	t.end()
	return nil
}

func (t *conTerm) Wait() int {
	<-t.done
	return t.exit
}

func (t *conTerm) SurvivesRestart() bool { return false }

func (t *conTerm) Refresh() {}
