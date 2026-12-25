// Package logfile writes the service's own log files in the data folder:
// logs/service.log, one plain line per thing the service did, and
// logs/runs/<session>.log, the output of the agents the service started.
//
// What may go in each is decided by the callers, in cmd/agentbus and api. This
// package only keeps the files private (0600 in a 0700 folder) and bounded.
package logfile

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Dir makes dir with mode 0700, and makes it 0700 again if it already existed
// with another mode.
func Dir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// openPrivate opens path for appending, creating it 0600, and makes an
// existing file 0600 too.
func openPrivate(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Log is a line log in one file that rotates by size: when a line would take
// the file past Max bytes, the file becomes <path>.1 (replacing any older one)
// and a new file starts. At most about 2×Max bytes are kept, unless the new
// file cannot be opened: then the old one grows until it can be.
type Log struct {
	mu   sync.Mutex
	path string
	max  int64
	now  func() time.Time
	f    *os.File
	size int64
	// moved is set while f is still <path>.1, after a rotation that failed
	// and could not give it its name back.
	moved bool
	// openFile is openPrivate; a test sets it to one that fails.
	openFile func(path string) (*os.File, error)
}

// Open opens or creates the log at path. max at or below zero means 10 MiB.
// now nil means time.Now.
func Open(path string, max int64, now func() time.Time) (*Log, error) {
	if max <= 0 {
		max = 10 << 20
	}
	if now == nil {
		now = time.Now
	}
	l := &Log{path: path, max: max, now: now, openFile: openPrivate}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Log) open() error {
	f, err := l.openFile(l.path)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, fi.Size()
	return nil
}

// Printf writes one line: the UTC time, then the formatted text. Line breaks in
// the text become spaces, so a line is always one line.
func (l *Log) Printf(format string, args ...any) {
	if l == nil {
		return
	}
	msg := strings.NewReplacer("\r", " ", "\n", " ").Replace(fmt.Sprintf(format, args...))
	l.mu.Lock()
	defer l.mu.Unlock()
	line := l.now().UTC().Format("2006-01-02T15:04:05.000Z") + " " + msg + "\n"
	if l.f == nil {
		return
	}
	if l.size > 0 && l.size+int64(len(line)) > l.max {
		// The old file is closed only once the new one is open. When the open
		// fails (no descriptor free, say), the old file gets its name back,
		// lines go on into it, past Max, and the next line tries again. When
		// it cannot get its name back, it stays <path>.1, and the next try
		// must not rename what is at path over it.
		old := l.f
		if !l.moved {
			l.moved = os.Rename(l.path, l.path+".1") == nil
		}
		if err := l.open(); err == nil {
			old.Close()
			l.moved = false
		} else if l.moved {
			l.moved = os.Rename(l.path+".1", l.path) != nil
		}
	}
	n, _ := io.WriteString(l.f, line)
	l.size += int64(n)
}

// Close closes the file. Lines written after it are dropped.
func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Tail keeps the last Max bytes written to it, and drops the rest. It is safe
// for concurrent writes, so one Tail can take a child's stdout and stderr.
type Tail struct {
	Max int
	mu  sync.Mutex
	buf []byte
	cut bool // bytes were dropped from the front
	mid bool // the last byte dropped was not a line end: buf starts inside a line
}

func (t *Tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(p)
	if len(p) >= t.Max {
		// Cut only when bytes were dropped: one write of exactly Max into
		// an empty buffer keeps it all.
		switch {
		case len(p) > t.Max:
			t.drop(p[len(p)-t.Max-1])
		case len(t.buf) > 0:
			t.drop(t.buf[len(t.buf)-1])
		}
		t.buf = append(t.buf[:0], p[len(p)-t.Max:]...)
		return n, nil
	}
	if over := len(t.buf) + len(p) - t.Max; over > 0 {
		t.drop(t.buf[over-1])
		t.buf = append(t.buf[:0], t.buf[over:]...)
	}
	t.buf = append(t.buf, p...)
	return n, nil
}

// drop notes that bytes were dropped, last the byte last.
func (t *Tail) drop(last byte) { t.cut, t.mid = true, last != '\n' }

// Bytes returns what is kept, and whether anything was dropped before it.
func (t *Tail) Bytes() ([]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.buf...), t.cut
}

// Lines returns what is kept, and whether it starts inside a line whose
// start was dropped. A drop that ended at a line end leaves whole lines.
func (t *Tail) Lines() ([]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.buf...), t.mid
}

// AppendTail appends data to the file at path, creating it 0600, then cuts the
// file to its last max bytes if it is longer. A cut that lands right after a
// line break keeps the line it starts; a cut inside a line starts at the first
// line break in the kept part instead. So the file never begins mid-line unless
// one line is longer than max.
func AppendTail(path string, data []byte, max int64) error {
	f, err := openPrivate(path)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	fi, serr := f.Stat()
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	if serr != nil {
		return serr
	}
	if fi.Size() <= max {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cut := int64(len(b)) - max
	keep := b[cut:]
	if cut > 0 && b[cut-1] != '\n' {
		if i := bytes.IndexByte(keep, '\n'); i >= 0 && i+1 < len(keep) {
			keep = keep[i+1:]
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cut-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // nothing left behind if the rename fails
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(keep); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
