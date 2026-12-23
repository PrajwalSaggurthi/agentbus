//go:build integration

package api

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gitBackend gives f a real git server at /git/ (git http-backend) with
// o/r.git, a main of one commit, that takes only intMarked as its
// credential, and answers the bare repository.
func gitBackend(t *testing.T, f *fakeService) string {
	t.Helper()
	exe, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("no git here")
	}
	root, home := t.TempDir(), t.TempDir()
	work := t.TempDir()
	intGit(t, work, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(work, "f.txt"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	intGit(t, work, "add", ".")
	intGit(t, work, "commit", "-q", "-m", "one")
	bare := filepath.Join(root, "o", "r.git")
	intGit(t, work, "clone", "-q", "--bare", work, bare)
	intGit(t, bare, "config", "http.receivepack", "true")
	backend := &cgi.Handler{Path: filepath.Join(strings.TrimSpace(string(exe)), "git-http-backend"),
		Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1", "HOME=" + home}, Stderr: io.Discard}
	f.setGit(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); a != intBasic(intMarked) && a != intBasic(intRotated) {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "SERVICEWORDS "+a, http.StatusUnauthorized)
			return
		}
		// net/http/cgi takes no chunked body; git http-backend does.
		r.TransferEncoding = nil
		backend.ServeHTTP(w, r)
	})
	return bare
}

// setGit sets what answers at f's /git/.
func (f *fakeService) setGit(h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.git = h
}

// intBasic is the Authorization a git service gets for the token tok.
func intBasic(tok string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+tok))
}

func intGitTry(t *testing.T, dir string, args ...string) (string, bool) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t",
		"GIT_COMMITTER_EMAIL=t@example.com", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

func intGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, ok := intGitTry(t, dir, args...)
	if !ok {
		t.Fatalf("git %v: %s", args, out)
	}
	return strings.TrimSpace(out)
}

// boxClone clones o/r.git through the integration's git form with tok, as
// a turn does, and makes a commit on a new agent/x: it answers the clone
// and the commit's id.
func boxClone(t *testing.T, e *env, tok string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	clone := filepath.Join(dir, "c")
	intGit(t, dir, "-c", "http.extraHeader=Authorization: Bearer "+tok, "clone", "-q", e.srv.URL+"/api/v0/integrations/gh/git/o/r.git", clone)
	intGit(t, clone, "config", "http.extraHeader", "Authorization: Bearer "+tok)
	intGit(t, clone, "checkout", "-q", "-b", "agent/x")
	if err := os.WriteFile(filepath.Join(clone, "a.txt"), []byte("the box's\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	intGit(t, clone, "add", ".")
	intGit(t, clone, "commit", "-q", "-m", "a")
	return clone, intGit(t, clone, "rev-parse", "HEAD")
}
