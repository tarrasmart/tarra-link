package linkxfer

import "testing"

// Windows cannot hold these names, and some of them reach devices or alternate streams: a Windows receiver refuses
// them (reserved device names with or without an extension, a colon, a trailing dot or space), a POSIX one keeps them.
func TestWindowsUnsafeNames(t *testing.T) {
	for name, want := range map[string]bool{
		"CON": true, "con.txt": true, "dir/NUL": true, "Aux.tar.gz": true, "COM1": true, "lpt9.log": true,
		"a:b": true, "C:/x": true, "file.txt:stream": true, "a.": true, "a ": true, "dir /a": true,
		"console.txt": false, "com10": false, "a.txt": false, "dir/b c.txt": false, "..x": false,
	} {
		if got := windowsUnsafe(name); got != want {
			t.Errorf("windowsUnsafe(%q) = %v, want %v", name, got, want)
		}
	}
	old := strictNames
	defer func() { strictNames = old }()
	strictNames = true
	if ValidName("dir/con.txt") || !ValidName("dir/a.txt") {
		t.Fatal("ValidName does not apply windowsUnsafe on Windows")
	}
	strictNames = false
	if !ValidName("dir/con.txt") {
		t.Fatal("POSIX keeps reserved names")
	}
}
