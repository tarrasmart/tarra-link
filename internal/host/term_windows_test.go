//go:build windows

package host

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"golang.org/x/sys/windows"
)

// proc is one row of the system's process list.
type proc struct {
	pid, parent uint32
	name        string
}

func processes(t *testing.T) []proc {
	t.Helper()
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		t.Fatalf("process snapshot: %v", err)
	}
	defer windows.CloseHandle(snap)
	var out []proc
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out = append(out, proc{pid: e.ProcessID, parent: e.ParentProcessID, name: strings.ToLower(windows.UTF16ToString(e.ExeFile[:]))})
	}
	return out
}

// children are the processes whose parent is pid and whose image is name ("" for any).
func children(t *testing.T, pid uint32, name string) []uint32 {
	var out []uint32
	for _, p := range processes(t) {
		if p.parent == pid && (name == "" || p.name == name) {
			out = append(out, p.pid)
		}
	}
	return out
}

// descendants are every process below pid.
func descendants(t *testing.T, pid uint32) []uint32 {
	all := processes(t)
	var out []uint32
	queue := []uint32{pid}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, p := range all {
			if p.parent == cur && p.pid != pid {
				out = append(out, p.pid)
				queue = append(queue, p.pid)
			}
		}
	}
	return out
}

// holdProcesses opens a handle to each pid so its end can be awaited without a pid reuse race.
func holdProcesses(t *testing.T, pids []uint32) []windows.Handle {
	t.Helper()
	var hs []windows.Handle
	for _, pid := range pids {
		h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			t.Fatalf("open process %d: %v", pid, err)
		}
		hs = append(hs, h)
		t.Cleanup(func() { _ = windows.CloseHandle(h) })
	}
	return hs
}

// allEnd fails unless every held process ends within d.
func allEnd(t *testing.T, what string, hs []windows.Handle, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for i, h := range hs {
		left := time.Until(deadline)
		if left < 0 {
			left = 0
		}
		if ev, _ := windows.WaitForSingleObject(h, uint32(left/time.Millisecond)); ev != windows.WAIT_OBJECT_0 {
			t.Fatalf("%s: process %d of %d still runs after %v", what, i+1, len(hs), d)
		}
	}
}

func powershell(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Fatalf("powershell.exe is needed for the Windows session tests: %v", err)
	}
	return p
}

// startTerm starts a ConPTY session running script in Windows PowerShell and drains its output like the host's pump.
func startTerm(t *testing.T, script string) (*conTerm, <-chan error) {
	t.Helper()
	term, err := WindowsBackend{}.Start(Spec{ID: "t", Argv: []string{powershell(t), "-NoLogo", "-NoProfile", "-Command", script}, Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	ct := term.(*conTerm)
	t.Cleanup(func() { _ = ct.Stop("force") })
	readEnd := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, ct)
		readEnd <- err
	}()
	return ct, readEnd
}

func waitDone(t *testing.T, what string, ct *conTerm, readEnd <-chan error, d time.Duration) int {
	t.Helper()
	exit := make(chan int, 1)
	go func() { exit <- ct.Wait() }()
	var code int
	select {
	case code = <-exit:
	case <-time.After(d):
		t.Fatalf("%s: Wait did not return within %v", what, d)
	}
	select {
	case err := <-readEnd:
		if err != nil {
			t.Fatalf("%s: output ended with %v, want a clean end", what, err)
		}
	case <-time.After(d):
		t.Fatalf("%s: output never ended within %v (the pseudo console stays open)", what, d)
	}
	return code
}

func conhosts(t *testing.T) []uint32 { return children(t, uint32(os.Getpid()), "conhost.exe") }

// Stop from the phone ends the shell, closes its pseudo console (no conhost.exe stays under the connector), the
// session reads stopped in session.list, a second Stop answers ok, and Stop of an unknown session is refused.
func TestWindowsStopFromThePhoneEndsTheShellAndItsConsole(t *testing.T) {
	before := map[uint32]bool{}
	for _, c := range conhosts(t) {
		before[c] = true
	}
	h, p := newHost(t, WindowsBackend{})
	p.control(map[string]any{"id": int64(1), "op": "session.start", "kind": "shell", "cols": int64(80), "rows": int64(24)})
	a := p.answer(t, 1)
	if a["ok"] != true {
		t.Fatalf("session.start: %v", a)
	}
	sid := a["session"].(string)
	p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 1, Payload: linkcodec.JCS(map[string]any{
		"kind": "terminal", "session": sid, "mode": "input", "cols": int64(80), "rows": int64(24),
	})}
	p.in <- input(1, "Write-Output ('mark' + 'er-42')\r")
	p.output(t, 1, "marker-42")
	s, _ := h.Session(sid)
	shell := holdProcesses(t, []uint32{uint32(s.term.(*conTerm).cmd.Process.Pid)})
	var fresh []uint32
	for _, c := range conhosts(t) {
		if !before[c] {
			fresh = append(fresh, c)
		}
	}
	if len(fresh) != 1 {
		t.Fatalf("want one new conhost.exe under the test process while the session runs, got %v", fresh)
	}
	console := holdProcesses(t, fresh)

	p.control(map[string]any{"id": int64(2), "op": "session.stop", "session": sid, "how": "stop"})
	if a := p.answer(t, 2); a["ok"] != true {
		t.Fatalf("first stop: %v", a)
	}
	allEnd(t, "shell after stop", shell, 5*time.Second)
	p.control(map[string]any{"id": int64(3), "op": "session.stop", "session": sid, "how": "stop"})
	if a := p.answer(t, 3); a["ok"] != true {
		t.Fatalf("second stop of a stopped session: %v", a)
	}
	p.control(map[string]any{"id": int64(4), "op": "session.list"})
	list, _ := p.answer(t, 4)["sessions"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["state"] != StateStopped {
		t.Fatalf("session.list right after stop: %v, want the session stopped", list)
	}
	allEnd(t, "conhost after stop", console, 10*time.Second)
	p.control(map[string]any{"id": int64(5), "op": "session.stop", "session": "none", "how": "stop"})
	if a := p.answer(t, 5); a["ok"] != false {
		t.Fatalf("stop of an unknown session: %v", a)
	}
}

// A shell that ignores Ctrl+C and never exits, and that started a second PowerShell in a console of its own (outside
// the pseudo console), is ended with its whole process tree by Stop.
func TestWindowsStopEndsAShellThatIgnoresCtrlCAndItsWholeTree(t *testing.T) {
	ps := powershell(t)
	ct, readEnd := startTerm(t, "[Console]::TreatControlCAsInput=$true; "+
		"Start-Process -WindowStyle Hidden '"+ps+"' -ArgumentList '-NoProfile','-Command','Start-Sleep 600'; "+
		"Start-Process -NoNewWindow '"+ps+"' -ArgumentList '-NoProfile','-Command','Start-Sleep 600'; "+
		"while ($true) { Start-Sleep 1 }")
	shell := uint32(ct.cmd.Process.Pid)
	var tree []uint32
	deadline := time.Now().Add(30 * time.Second)
	for {
		tree = nil
		for _, pid := range descendants(t, shell) {
			for _, p := range processes(t) {
				if p.pid == pid && p.name == "powershell.exe" {
					tree = append(tree, pid)
				}
			}
		}
		if len(tree) >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the two child PowerShells never started (found %v)", tree)
		}
		time.Sleep(200 * time.Millisecond)
	}
	held := holdProcesses(t, append([]uint32{shell}, tree...))
	if err := ct.Signal("INT"); err != nil {
		t.Fatalf("Ctrl+C: %v", err)
	}
	time.Sleep(time.Second)
	if ev, _ := windows.WaitForSingleObject(held[0], 0); ev == windows.WAIT_OBJECT_0 {
		t.Fatal("the shell ended on Ctrl+C; this test needs one that ignores it")
	}
	if err := ct.Stop("stop"); err != nil {
		t.Fatalf("stop: %v", err)
	}
	waitDone(t, "stop", ct, readEnd, 10*time.Second)
	allEnd(t, "shell and its children", held, 5*time.Second)
}

// The shell ending by itself ends the session with its exit code; Stop twice and Stop racing that exit both answer
// without an error and leave no pseudo console behind.
func TestWindowsShellExitAndStopRacesEndTheSession(t *testing.T) {
	before := len(conhosts(t))
	ct, readEnd := startTerm(t, "exit 3")
	if code := waitDone(t, "own exit", ct, readEnd, 15*time.Second); code != 3 {
		t.Fatalf("exit code %d, want 3", code)
	}
	if err := ct.Stop("stop"); err != nil {
		t.Fatalf("stop after the shell ended: %v", err)
	}
	for i, delay := range []time.Duration{0, 200 * time.Millisecond, 400 * time.Millisecond, 600 * time.Millisecond, 900 * time.Millisecond} {
		ct, readEnd := startTerm(t, "Start-Sleep -Milliseconds 500; exit 4")
		time.Sleep(delay)
		errs := make(chan error, 2)
		go func() { errs <- ct.Stop("stop") }()
		go func() { errs <- ct.Stop("force") }()
		for range 2 {
			if err := <-errs; err != nil {
				t.Fatalf("race %d: stop: %v", i, err)
			}
		}
		waitDone(t, fmt.Sprintf("race %d", i), ct, readEnd, 10*time.Second)
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(conhosts(t)) > before {
		if time.Now().After(deadline) {
			t.Fatalf("conhost.exe left under the test process: %v (before %d)", conhosts(t), before)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Detach (what `run` does when it ends on Ctrl+C) ends the shell, its children and the pseudo console.
func TestWindowsDetachEndsTheShellAndItsConsole(t *testing.T) {
	before := map[uint32]bool{}
	for _, c := range conhosts(t) {
		before[c] = true
	}
	ps := powershell(t)
	ct, readEnd := startTerm(t, "Start-Process -WindowStyle Hidden '"+ps+"' -ArgumentList '-NoProfile','-Command','Start-Sleep 600'; while ($true) { Start-Sleep 1 }")
	shell := uint32(ct.cmd.Process.Pid)
	var kids []uint32
	for deadline := time.Now().Add(30 * time.Second); len(kids) == 0; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the child PowerShell never started")
		}
		kids = descendants(t, shell)
	}
	var fresh []uint32
	for _, c := range conhosts(t) {
		if !before[c] {
			fresh = append(fresh, c)
		}
	}
	held := holdProcesses(t, append(append([]uint32{shell}, kids...), fresh...))
	if err := ct.Detach(); err != nil {
		t.Fatalf("detach: %v", err)
	}
	waitDone(t, "detach", ct, readEnd, 10*time.Second)
	allEnd(t, "shell, child and conhost after detach", held, 10*time.Second)
}

// A connector killed outright (Task Manager, taskkill /F) leaves neither its shells, their children nor their
// pseudo consoles behind.
func TestWindowsAKilledConnectorLeavesNoShellOrConsole(t *testing.T) {
	if os.Getenv("C108_HELPER") == "1" {
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestWindowsSessionHelper$")
	cmd.Env = append(os.Environ(), "C108_HELPER=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("helper: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatalf("helper said nothing: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "shell ")))
	if err != nil {
		t.Fatalf("helper line %q", line)
	}
	var kids []uint32
	for deadline := time.Now().Add(30 * time.Second); len(kids) == 0; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the helper's shell never started its child")
		}
		kids = descendants(t, uint32(pid))
	}
	consoles := children(t, uint32(cmd.Process.Pid), "conhost.exe")
	if len(consoles) == 0 {
		t.Fatal("no conhost.exe under the helper")
	}
	held := holdProcesses(t, append(append([]uint32{uint32(pid)}, kids...), consoles...))
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill helper: %v", err)
	}
	allEnd(t, "shell, child and conhost after the connector was killed", held, 10*time.Second)
}

// TestWindowsSessionHelper is the killed connector of the test above: it starts a session and waits to be killed.
func TestWindowsSessionHelper(t *testing.T) {
	if os.Getenv("C108_HELPER") != "1" {
		t.Skip("runs only as the helper of TestWindowsAKilledConnectorLeavesNoShellOrConsole")
	}
	ps := powershell(t)
	term, err := WindowsBackend{}.Start(Spec{ID: "h", Argv: []string{ps, "-NoProfile", "-Command",
		"Start-Process -WindowStyle Hidden '" + ps + "' -ArgumentList '-NoProfile','-Command','Start-Sleep 600'; while ($true) { Start-Sleep 1 }"}, Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	go func() { _, _ = io.Copy(io.Discard, term) }()
	fmt.Printf("shell %d\n", term.(*conTerm).cmd.Process.Pid)
	time.Sleep(10 * time.Minute)
}
