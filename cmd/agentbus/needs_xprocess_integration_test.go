//go:build integration

package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An agent whose package needs codex runs on a machine without it: its turn is
// made, and ends failed with the package's own words on how to install it. An
// agent whose package says nothing keeps the harness's own hint. The runner is
// a process of its own.
func TestXProcAMissingNeedsHowEndsTheTurn(t *testing.T) {
	t.Parallel()
	reg := t.TempDir()
	if err := os.Mkdir(filepath.Join(reg, "agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	const how = "Ask Sam to put codex on the build box."
	for name, needs := range map[string]string{"told": "needs: {runner: [{name: codex, how: " + how + "}]}\n", "plain": ""} {
		doc := "package: " + name + "\nkind: agent\nversion: 1\ntitle: T\ndescription: Made up.\n" + needs +
			"spec: {name: " + name + ", harness: codex, access: subscription, mode: direct}\n"
		if err := os.WriteFile(filepath.Join(reg, "agents", name+".yaml"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	x := startServerEnv(t, []string{"AGENTBUS_TEST_PACKAGES=" + reg})
	x.setAgentEnv("PATH=" + fakeAgentOnlyDir(t, "claude") + ":/usr/bin:/bin")
	x.addRunner("box", t.TempDir())
	f := x.folders()[0]
	for name, want := range map[string]string{"told": how, "plain": "Install the Codex CLI (npm install -g @openai/codex)"} {
		code, raw := x.post("/api/v0/agents", map[string]any{"from": map[string]any{"package": name}})
		var ag struct {
			ID    string `json:"id"`
			Ready bool   `json:"ready"`
			Why   string `json:"why"`
		}
		if code != http.StatusCreated || json.Unmarshal(raw, &ag) != nil || ag.Ready != (name == "plain") || strings.Contains(ag.Why, how) != (name == "told") {
			t.Fatalf("%s: %d %s", name, code, raw)
		}
		code, st := x.startTurnX(map[string]any{"agent": ag.ID, "prompt": "hi", "folder_ref": f.Ref, "machine": f.Machine, "mode": "direct"})
		if code/100 != 2 || st.Turn == "" {
			t.Fatalf("%s, its turn: %d %+v", name, code, st)
		}
		x.waitTurnEnd(st.Turn, "failed")
		if _, why := x.turnOf(st.Turn); !strings.HasPrefix(why, "agent codex cannot start: the program codex is not on the service's PATH. "+want) || (name == "told") == strings.Contains(why, "npm install") {
			t.Errorf("%s, its turn ended with %q", name, why)
		}
	}
}
