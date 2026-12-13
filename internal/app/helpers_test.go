package app

import "testing"

// The mod gzips a log before it sends it, so a name it produces must pass; the
// names a browser or an attacker would try must not.
func TestAllowedName(t *testing.T) {
	accepted := []string{"Timestone.log", "CRASH.LOG", "notes.txt", "bundle.zip", "crash.log.gz", "session.log.gz"}
	for _, name := range accepted {
		if !allowedName(name) {
			t.Errorf("allowedName(%q) = false, want true", name)
		}
	}
	refused := []string{"crash.gz.exe", "log", "archive.tar.gz.exe", "", "crash.log.gz.sh"}
	for _, name := range refused {
		if allowedName(name) {
			t.Errorf("allowedName(%q) = true, want false", name)
		}
	}
}
