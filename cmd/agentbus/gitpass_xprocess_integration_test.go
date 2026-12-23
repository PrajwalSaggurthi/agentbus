//go:build integration

package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/testwait"
)

// gitCompleted are the integration.completed events of session's calls of
// tool.
func (f *edgeFixture) gitCompleted(session, tool string) []event.Event {
	var out []event.Event
	for _, e := range f.x.sessionEvents(session) {
		if e.Kind == event.IntegrationCompleted && e.ToolName == tool {
			out = append(out, e)
		}
	}
	return out
}

// Real git does through the edge all it does at the service itself, over
// protocol v0 and v2, with a turn's token from a separate runner: clone,
// fetch, push, a new branch, a tag, a forced push and a delete. What the
// service refuses shows its own reason, and only that: AgentBus refuses none
// of it. The service never gets the turn's token, and the turn never gets
// the service's.
func TestXProcGitOperations(t *testing.T) {
	t.Parallel()
	f := newEdgeFixture(t)
	f.setRules(t, []string{"tool:github_git_read", "tool:github_git_push"}, nil)
	// The service's own rule: main takes no push.
	hook := "#!/bin/sh\nif [ \"$1\" = refs/heads/main ]; then echo 'GH013: main is protected at the service' >&2; exit 1; fi\n"
	if err := os.WriteFile(filepath.Join(f.bare, "hooks", "update"), []byte(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	st, rep := f.turn(t, "sandbox")
	remote := f.x.base + f.remote + "o/r.git"
	for _, proto := range []string{"0", "2"} {
		git := func(dir string, args ...string) (string, bool) {
			t.Helper()
			out, ok := edgeGit(t, dir, append([]string{"-c", "protocol.version=" + proto,
				"-c", "http.extraHeader=Authorization: Bearer " + rep.ToolsToken}, args...)...)
			if strings.Contains(out, ghMarked) {
				t.Errorf("v%s: git %s shows the service's token", proto, args[0])
			}
			return out, ok
		}
		must := func(dir string, args ...string) {
			t.Helper()
			if out, ok := git(dir, args...); !ok {
				t.Fatalf("v%s: git %v: %s", proto, args, out)
			}
		}
		at := func(ref string) string {
			out, _ := edgeGit(t, f.bare, "rev-parse", "--verify", "-q", ref)
			return strings.TrimSpace(out)
		}
		branch := "agent/v" + proto
		work := filepath.Join(t.TempDir(), "w")
		must(filepath.Dir(work), "clone", "-q", remote, work)
		commit := func(name string) string {
			t.Helper()
			os.WriteFile(filepath.Join(work, name), []byte(name+proto+"\n"), 0o644)
			mustEdgeGit(t, work, "add", "-A")
			mustEdgeGit(t, work, "commit", "-q", "-m", name)
			return mustEdgeGit(t, work, "rev-parse", "HEAD")
		}
		// A new branch, then a fast-forward of it.
		for _, name := range []string{"one", "two"} {
			id := commit(name)
			must(work, "push", "origin", "HEAD:refs/heads/"+branch)
			if at("refs/heads/"+branch) != id {
				t.Fatalf("v%s: %s did not land", proto, name)
			}
		}
		// A tag.
		mustEdgeGit(t, work, "tag", "v"+proto)
		must(work, "push", "origin", "v"+proto)
		if at("refs/tags/v"+proto) == "" {
			t.Fatalf("v%s: the tag did not land", proto)
		}
		// A forced push: refused by git itself unforced, taken forced.
		mustEdgeGit(t, work, "commit", "-q", "--amend", "-m", "rewritten")
		id := mustEdgeGit(t, work, "rev-parse", "HEAD")
		if out, ok := git(work, "push", "origin", "HEAD:refs/heads/"+branch); ok || !strings.Contains(out, "non-fast-forward") {
			t.Fatalf("v%s: an unforced rewrite: %v %s", proto, ok, out)
		}
		must(work, "push", "--force", "origin", "HEAD:refs/heads/"+branch)
		if at("refs/heads/"+branch) != id {
			t.Fatalf("v%s: the forced push did not land", proto)
		}
		// A fetch of what another pushed, with commits in common.
		other := filepath.Join(t.TempDir(), "o")
		must(filepath.Dir(other), "clone", "-q", "-b", branch, remote, other)
		id = commit("three")
		must(work, "push", "origin", "HEAD:refs/heads/"+branch)
		must(other, "fetch", "-q", "origin")
		if got := mustEdgeGit(t, other, "rev-parse", "origin/"+branch); got != id {
			t.Fatalf("v%s: the fetch got %s, want %s", proto, got, id)
		}
		// What the service refuses, in its own words.
		before := at("refs/heads/main")
		out, ok := git(work, "push", "origin", "HEAD:refs/heads/main")
		if ok || !strings.Contains(out, "remote: GH013: main is protected at the service") || !strings.Contains(out, "[remote rejected]") || at("refs/heads/main") != before {
			t.Fatalf("v%s: a push the service refuses: %v %s", proto, ok, out)
		}
		// A delete.
		must(work, "push", "origin", "--delete", branch)
		if at("refs/heads/"+branch) != "" {
			t.Fatalf("v%s: the branch is still there", proto)
		}
	}
	// A push the service refused is a 200 all the same, with no error: what
	// git's answer said is not read.
	var pushes []event.Event
	testwait.Until(t, "the 7 pushes over each protocol in the record", func() bool {
		pushes = f.gitCompleted(st.Session, "github_git_push")
		return len(pushes) >= 14
	})
	for _, e := range pushes {
		if e.Status != 200 || e.Error != "" || e.Repository != "o/r" || e.Turn != st.Turn || e.IntegrationSent == 0 {
			t.Errorf("a push recorded: %+v", e)
		}
	}
	f.gh.mu.Lock()
	for _, h := range f.gh.headers {
		if strings.Contains(h, rep.ToolsToken) || strings.Contains(h, f.x.tok) {
			t.Error("the service got a token of AgentBus")
		}
	}
	f.gh.mu.Unlock()
	f.endTurn(t, st)
}

// A service that stays silent holds only the turn that asked: another turn's
// git goes on, and the held requests end once their turn is stopped, though
// their own connections stay open. One has a body the service never takes,
// so nothing on its connection could tell. Each end is recorded.
func TestXProcGitSilentServiceHoldsOneTurn(t *testing.T) {
	t.Parallel()
	f := newEdgeFixture(t)
	f.setRules(t, []string{"tool:github_git_read", "tool:github_git_push"}, nil)
	st, rep := f.turn(t, "sandbox")
	url := f.x.base + f.remote + "o/r.git/"

	arrived, release := make(chan struct{}, 2), make(chan struct{})
	t.Cleanup(func() { close(release) }) // before the fake closes
	f.gh.mu.Lock()
	f.gh.silent = func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release
	}
	f.gh.mu.Unlock()
	send := func(method, path string, body io.Reader) chan error {
		req, err := http.NewRequest(method, url+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+rep.ToolsToken)
		if body != nil {
			req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
		}
		done := make(chan error, 1)
		go func() {
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_, err = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			done <- err
		}()
		return done
	}
	refs := send("GET", "info/refs?service=git-upload-pack", nil)
	push := send("POST", "git-receive-pack", endless{})
	testwait.Recv(t, "a request to arrive", arrived)
	testwait.Recv(t, "the other to arrive", arrived)

	// Another turn is not held.
	f.gh.mu.Lock()
	f.gh.silent = nil
	f.gh.mu.Unlock()
	os.Remove(f.report)
	st2, rep2 := f.turn(t, "sandbox")
	if out, ok := edgeGit(t, t.TempDir(), "-c", "http.extraHeader=Authorization: Bearer "+rep2.ToolsToken, "ls-remote", url[:len(url)-1]); !ok {
		t.Fatalf("another turn's git: %s", out)
	}
	select {
	case <-refs:
		t.Fatal("the silent refs list ended by itself")
	case <-push:
		t.Fatal("the silent push ended by itself")
	default:
	}
	if code, raw := f.x.post("/api/v0/turns/"+st.Turn+"/stop", nil); code/100 != 2 {
		t.Fatalf("stop: %d %s", code, raw)
	}
	testwait.Recv(t, "the refs list to end with its turn", refs)
	testwait.Recv(t, "the push to end with its turn", push)
	for _, tool := range []string{"github_git_read", "github_git_push"} {
		var evs []event.Event
		testwait.Until(t, tool+"'s end in the record", func() bool {
			evs = f.gitCompleted(st.Session, tool)
			return len(evs) == 1
		})
		if evs[0].Status != 0 || evs[0].Error == "" {
			t.Errorf("%s recorded: %+v", tool, evs[0])
		}
	}
	f.endTurn(t, st2)
}

// endless is a body that never ends.
type endless struct{}

func (endless) Read(p []byte) (int, error) { clear(p); return len(p), nil }
