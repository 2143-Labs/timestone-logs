package app

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Spool is the on-PVC staging area: accepted uploads land here, the shipper
// drains them to SeaweedFS, the review UI serves them while they exist.
type Spool struct {
	dir string
	max int64

	mu   sync.Mutex
	used int64
}

// NewSpool prepares dir and .incoming and measures what is already on disk.
func NewSpool(dir string, max int64) (*Spool, error) {
	if dir == "" {
		return nil, fmt.Errorf("app: spool: a directory is required")
	}
	if err := os.MkdirAll(filepath.Join(dir, ".incoming"), 0o755); err != nil {
		return nil, fmt.Errorf("app: spool: prepare %s: %w", dir, err)
	}
	used, err := dirUsage(dir)
	if err != nil {
		return nil, fmt.Errorf("app: spool: measure %s: %w", dir, err)
	}
	return &Spool{dir: dir, max: max, used: used}, nil
}

func dirUsage(root string) (int64, error) {
	var total int64
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil // a file that vanished mid-walk does not count
		}
		total += info.Size()
		return nil
	})
	return total, err
}

// Dir is the spool root.
func (s *Spool) Dir() string { return s.dir }

// Used is the number of bytes currently committed to the spool.
func (s *Spool) Used() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used
}

// HasRoom reports whether size more bytes fit under the spool cap. A zero cap
// means unlimited.
func (s *Spool) HasRoom(size int64) bool {
	if s.max <= 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used+size <= s.max
}

// Create opens a fresh temp file under .incoming for one upload.
func (s *Spool) Create() (*os.File, string, error) {
	id, err := newUUID()
	if err != nil {
		return nil, "", err
	}
	path := filepath.Join(s.dir, ".incoming", id+".part")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, "", fmt.Errorf("app: spool: create %s: %w", path, err)
	}
	return f, path, nil
}

// Commit renames a finished temp file to <dir>/<yyyy>/<mm>/<dd>/<id>-<name>.
func (s *Spool) Commit(tempPath, id, name string, received time.Time) (string, error) {
	received = received.UTC()
	dstDir := filepath.Join(s.dir, received.Format("2006"), received.Format("01"), received.Format("02"))
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return "", fmt.Errorf("app: spool: make %s: %w", dstDir, err)
	}
	final := filepath.Join(dstDir, id+"-"+cleanName(name))
	if err := os.Rename(tempPath, final); err != nil {
		return "", fmt.Errorf("app: spool: commit %s: %w", final, err)
	}
	if info, err := os.Stat(final); err == nil {
		s.mu.Lock()
		s.used += info.Size()
		s.mu.Unlock()
	}
	return final, nil
}

// Drop removes a spooled file and takes its bytes off the used total.
func (s *Spool) Drop(path string) {
	if path == "" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if err := os.Remove(path); err != nil {
		return
	}
	s.mu.Lock()
	s.used -= info.Size()
	if s.used < 0 {
		s.used = 0
	}
	s.mu.Unlock()
}

// Path is where an upload lives on the spool, derived from the row: the
// shipper's ack deletes it and the review UI streams from it.
func (s *Spool) Path(id, name string, received time.Time) string {
	received = received.UTC()
	return filepath.Join(s.dir, received.Format("2006"), received.Format("01"), received.Format("02"),
		id+"-"+cleanName(name))
}

// spoolStatus maps a write failure to the upload status it deserves: a full
// disk is 507 and retryable, anything else is a server error.
func spoolStatus(err error) (int, string) {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return 507, "spool-full"
	}
	return 500, "db-error"
}
