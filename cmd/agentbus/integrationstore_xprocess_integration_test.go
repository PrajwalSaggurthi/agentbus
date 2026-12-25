//go:build integration

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/integration"
	"github.com/staysup/agentbus/packages"
	"github.com/staysup/agentbus/queue"
	"github.com/staysup/agentbus/testwait"
)

// integrationEvents are the integration.added and integration.removed the
// stream has told of.
func integrationEvents(evs []event.Event) (out []string) {
	for _, e := range evs {
		if e.Kind == event.IntegrationAdded || e.Kind == event.IntegrationRemoved {
			out = append(out, string(e.Kind)+" "+e.Integration)
		}
	}
	return out
}

// ownPackage is a registry with one made-up integration package, own, that has
// git alone.
func ownPackage(t *testing.T) string {
	t.Helper()
	reg := t.TempDir()
	if err := os.Mkdir(filepath.Join(reg, "integrations"), 0o700); err != nil {
		t.Fatal(err)
	}
	doc := "package: own\nkind: integration\nversion: 1\ntitle: Own\ndescription: Made up.\nneeds: {secret: {how: Make one.}}\nspec:\n  name: own\n  git:\n    endpoint: https://git.example.invalid\n    user: x\n"
	if err := os.WriteFile(filepath.Join(reg, "integrations", "own.yaml"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return reg
}

// Control stops once an add, and later a removal, is written and before its
// event is: the next control's record says each, once, however often it starts
// again. What the add leaves is an integration that is not ready.
func TestXProcAStopBeforeAnIntegrationsEvent(t *testing.T) {
	t.Parallel()
	reg := ownPackage(t)
	x := startServerEnv(t, []string{"AGENTBUS_TEST_PACKAGES=" + reg}, "claude")
	pkgs, err := packages.Load(os.DirFS(reg), packages.SourceBuiltin)
	if err != nil {
		t.Fatal(err)
	}
	// stopped does one change as control does, in its own database, and ends
	// before anything is told.
	stopped := func(change func(*integration.Store) error) {
		t.Helper()
		x.whileStopped(func() {
			q, err := queue.Open(filepath.Join(x.serverHome, "jobs.db"), nil, "own_0123456789abcdef")
			if err != nil {
				t.Fatal(err)
			}
			defer q.Close()
			s, err := integration.Open(q, pkgs.Integration)
			if err != nil {
				t.Fatal(err)
			}
			if err := change(s); err != nil {
				t.Fatal(err)
			}
		})
	}
	rec, _ := pkgs.Integration("own")
	rec.Added = time.Unix(1, 0).UTC()
	want := []string{"integration.added own"}
	told := func(when string) {
		t.Helper()
		heard := x.follow()
		waitFor(t, "the record to say "+want[len(want)-1]+" "+when, func() bool { return len(integrationEvents(heard())) >= len(want) })
		// Something recorded after it: all that was due is in the record.
		code, raw := x.post("/api/v0/keys", map[string]any{"name": "mark"})
		var k struct {
			ID string `json:"id"`
		}
		if code != 201 || json.Unmarshal(raw, &k) != nil {
			t.Fatalf("make a key: %d", code)
		}
		waitFor(t, "the key made after it", func() bool {
			return slices.ContainsFunc(heard(), func(e event.Event) bool { return e.Kind == event.KeyCreated && e.KeyID == k.ID })
		})
		if got := integrationEvents(heard()); !slices.Equal(got, want) {
			t.Fatalf("%s, the record says %v, want %v", when, got, want)
		}
	}
	stopped(func(s *integration.Store) error { return s.Add(integration.Caller{}, rec, nil) })
	told("after the stop")
	x.whileStopped(func() {})
	told("after another start")

	code, raw := x.get("/api/v0/integrations/own")
	var v struct {
		Ready bool   `json:"ready"`
		Why   string `json:"why"`
	}
	if code != 200 || json.Unmarshal(raw, &v) != nil || v.Ready || !strings.Contains(v.Why, "no secret integration/own is set") {
		t.Fatalf("the integration: %d %s", code, raw)
	}
	stopped(func(s *integration.Store) error { return s.Remove(integration.Caller{}, "own", nil) })
	want = append(want, "integration.removed own")
	told("after the stop")
	x.whileStopped(func() {})
	told("after another start")
}

// A folder a build of main kept integrations.json in: control does not start on
// it and says in one sentence what to run; the program brings the integrations
// in and leaves the file; and control then serves them.
func TestXProcIntegrationsFileOfABuildOfMain(t *testing.T) {
	t.Parallel()
	x := startServerEnv(t, []string{"AGENTBUS_TEST_PACKAGES=" + ownPackage(t)}, "claude")
	tool := filepath.Join(t.TempDir(), "upgrade073")
	if out, err := exec.Command("go", "build", "-o", tool, "../../tools/upgrade073").CombinedOutput(); err != nil {
		t.Fatalf("build the program: %v\n%s", err, out)
	}
	file := filepath.Join(x.serverHome, queue.IntegrationsFilePath)
	text := `{"integrations":[{"name":"own","git":{"endpoint":"https://other.example.invalid","user":"x"},"from":{"package":"own","version":1},"added":"2026-12-23T10:00:00Z"}]}`
	x.whileStopped(func() {
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		// One that starts all the same is stopped by the failure's cleanup.
		refused := exec.Command(x.bin, "server", "-listen", "127.0.0.1:0")
		refused.Env = x.control.env
		var said strings.Builder
		refused.Stdout, refused.Stderr = &said, &said
		if err := refused.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = refused.Process.Signal(syscall.SIGTERM) })
		ended := make(chan error, 1)
		go func() { ended <- refused.Wait() }()
		if err := testwait.Recv(t, "control to refuse the folder", ended); err == nil || !strings.Contains(said.String(), "integrations.json") || !strings.Contains(said.String(), "run upgrade073") {
			t.Fatalf("control on the folder: %v %q", err, said.String())
		}
		if out, err := exec.Command(tool, x.serverHome).CombinedOutput(); err != nil || !strings.Contains(string(out), "Brought 1 integrations") {
			t.Fatalf("the upgrade: %v\n%s", err, out)
		}
	})
	if code, raw := x.get("/api/v0/integrations/own"); code != 200 || !strings.Contains(string(raw), "git.example.invalid") || strings.Contains(string(raw), "other.example") {
		t.Fatalf("the integration: %d %s", code, raw)
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != text {
		t.Fatalf("the file changed: %v", err)
	}
}
