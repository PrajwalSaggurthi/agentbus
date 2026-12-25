package packages

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

// good is a valid agent package; each refusal case changes one thing of it.
const good = `package: test_one
kind: agent
version: 1
title: Test one
description: A test agent.
inputs:
  type: object
  properties:
    harness: {type: string}
  required: [harness]
spec:
  name: Test one
  description: Reviews things.
  harness: $inputs.harness
  access: subscription
  mode: sandbox
`

func refusal(t *testing.T, err error) *Refusal {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("not a refusal: %v", err)
	}
	return r
}

func TestParseGood(t *testing.T) {
	p, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if p.Package != "test_one" || p.Kind != KindAgent || p.Version != 1 || p.Spec["harness"] != "$inputs.harness" ||
		p.Inputs == nil || p.Inputs.Properties["harness"].Type != "string" || p.Source != "" {
		t.Fatalf("parsed %+v", p)
	}
}

// Every refusal names the field it is about.
func TestEveryRefusalNamesItsField(t *testing.T) {
	swap := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("the case changes nothing: %q", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	for _, c := range []struct {
		name, doc, field string
	}{
		{"unknown field", good + "extra: 1\n", "extra"},
		{"source set by its writer", good + "source: builtin\n", "source"},
		{"bad name", swap("package: test_one", "package: Test-One"), "package"},
		{"no name", swap("package: test_one\n", ""), "package"},
		{"unknown kind", swap("kind: agent", "kind: robot"), "kind"},
		{"version zero", swap("version: 1", "version: 0"), "version"},
		{"version text", swap("version: 1", "version: one"), "version"},
		{"version absent", swap("version: 1\n", ""), "version"},
		{"title on two lines", swap("title: Test one", `title: "Test\none"`), "title"},
		{"no description", swap("description: A test agent.\n", ""), "description"},
		{"inputs not an object type", swap("  type: object", "  type: array"), "inputs.type"},
		{"inputs keyword", swap("  required: [harness]", "  required: [harness]\n  additionalProperties: false"), "inputs.additionalProperties"},
		{"input not a string", swap("harness: {type: string}", "harness: {type: number}"), "inputs.properties.harness.type"},
		{"input keyword", swap("harness: {type: string}", "harness: {type: string, pattern: x}"), "inputs.properties.harness.pattern"},
		{"input bad name", swap("    harness: {type: string}\n  required: [harness]", "    Harness: {type: string}"), "inputs.properties.Harness"},
		{"required names no input", swap("required: [harness]", "required: [harness, model]"), "inputs.required"},
		{"input no field uses", swap("    harness: {type: string}", "    harness: {type: string}\n    model: {type: string}"), "inputs.properties.model"},
		{"empty default checked as given", swap("harness: {type: string}", `harness: {type: string, default: ""}`), "spec.harness"},
		{"default outside its enum", swap("harness: {type: string}", "harness: {type: string, enum: [claude], default: codex}"), "inputs.properties.harness.default"},
		{"uses shape", swap("spec:", "uses: [start_agent]\nspec:"), "uses[0]"},
		{"uses names no harness kind", swap("spec:", "uses: [harness/codex]\nspec:"), "uses[0]"},
		{"no spec", good[:strings.Index(good, "spec:")], "spec"},
		{"spec field unknown", swap("  mode: sandbox", "  mode: sandbox\n  tools: all"), "spec.tools"},
		{"spec key_env", swap("  mode: sandbox", "  mode: sandbox\n  key_env: OPENROUTER_API_KEY"), "spec.key_env"},
		{"spec not a string", swap("  mode: sandbox", "  mode: 3"), "spec.mode"},
		{"spec missing harness", swap("  harness: $inputs.harness\n", ""), "spec.harness"},
		{"expression in text", swap("description: Reviews things.", "description: Reviews $inputs.harness things."), "spec.description"},
		{"expression of another kind", swap("harness: $inputs.harness", "harness: ${{ inputs.harness }}"), "spec.harness"},
		{"expression names no input", swap("harness: $inputs.harness", "harness: $inputs.other"), "spec.harness"},
		{"agent check: mode", swap("mode: sandbox", "mode: admin"), "spec.mode"},
		{"agent check: access", swap("access: subscription", "access: telepathy"), "spec.access"},
		{"agent check: name", swap("  name: Test one", `  name: "two\nlines"`), "spec.name"},
		{"agent check: description", swap("description: Reviews things.", "description: "+strings.Repeat("x", 16<<10+1)), "spec.description"},
		{"key twice", swap("title: Test one", "title: Test one\ntitle: Again"), "title"},
		{"float", swap("version: 1", "version: 1.5"), "version"},
	} {
		_, err := Parse([]byte(c.doc))
		if err == nil {
			t.Errorf("%s: taken", c.name)
			continue
		}
		r := refusal(t, err)
		if r.Field != c.field || !strings.HasPrefix(r.Error(), c.field+": ") {
			t.Errorf("%s: field %q (%v), want %q", c.name, r.Field, r, c.field)
		}
	}
}

// The kinds this release does not add are refused by name.
func TestOtherKindsRefusedByName(t *testing.T) {
	for _, k := range []string{KindProgram} {
		_, err := Parse([]byte(strings.Replace(good, "kind: agent", "kind: "+k, 1)))
		r := refusal(t, err)
		if r.Field != "kind" || !strings.Contains(r.Why, "kind "+k+" is not supported yet") {
			t.Errorf("%s: %v", k, r)
		}
	}
	// harness is no kind (his decision, 2026-12-17): installing software is
	// no package's job.
	_, err := Parse([]byte(strings.Replace(good, "kind: agent", "kind: harness", 1)))
	if r := refusal(t, err); r.Field != "kind" || r.Why != "must be agent, integration, policy, program" {
		t.Errorf("harness: %v", r)
	}
}

// A field that could hold a secret is refused: by its name at any depth,
// and by a value shaped like a key.
func TestSecretShapedFieldsRefused(t *testing.T) {
	for _, c := range []struct{ name, doc, field string }{
		{"api_key in the header", good + "api_key: x\n", "api_key"},
		{"token in the spec", strings.Replace(good, "  mode: sandbox", "  mode: sandbox\n  token: abc", 1), "spec.token"},
		{"password as an input", strings.Replace(good, "    harness: {type: string}", "    harness: {type: string}\n    password: {type: string}", 1), "inputs.properties.password"},
		{"a key as a value", strings.Replace(good, "description: Reviews things.", "description: sk-ant-api03-"+strings.Repeat("a", 90), 1), "spec.description"},
		{"a key in a comment", "# sk-ant-api03-" + strings.Repeat("a", 90) + "\n" + good, ""},
		{"a key after a value", strings.Replace(good, "title: Test one", "title: Test one # sk-ant-api03-"+strings.Repeat("a", 90), 1), ""},
		{"a bearer token in a default", strings.Replace(good, "harness: {type: string}", `harness: {type: string, default: "Bearer abcdefghijklmnopqrstuvwxyz0123456789"}`, 1), "inputs.properties.harness.default"},
	} {
		_, err := Parse([]byte(c.doc))
		if err == nil {
			t.Errorf("%s: taken", c.name)
			continue
		}
		r := refusal(t, err)
		if r.Field != c.field || !strings.Contains(r.Why, "secret") {
			t.Errorf("%s: %v, want field %s and the word secret", c.name, r, c.field)
		}
	}
}

// The file as a whole: too long, not YAML, two documents, an alias. The
// parser's own words are never passed on.
func TestWholeFileRefusals(t *testing.T) {
	for _, c := range []struct{ name, doc, want string }{
		{"too long", strings.Repeat("#", MaxSize+1), "at most 65536 bytes"},
		{"not yaml", "package: [unclosed\n", "not valid YAML or JSON (line"},
		{"two documents", good + "---\n" + good, "one document"},
		{"empty", "", "empty"},
		{"a list", "- a\n", "one object"},
		{"alias", "a: &x 1\nb: *x\n", "aliases"},
	} {
		_, err := Parse([]byte(c.doc))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// CheckFile holds the folder to its kind and the file name to the package.
func TestCheckFile(t *testing.T) {
	if _, err := CheckFile("agents/test_one.yaml", []byte(good)); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckFile("/somewhere/registry/agents/test_one.yaml", []byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ path, want string }{
		{"agents/other.yaml", "package: is test_one, but the file is named other.yaml"},
		{"programs/test_one.yaml", "kind: is agent, but programs/ holds program packages"},
		{"agents/test_one.yml", "ends in .yaml"},
		{"misc/test_one.yaml", "agents/, integrations/, policies/ or programs/"},
	} {
		if _, err := CheckFile(c.path, []byte(good)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.path, err, c.want)
		}
	}
}

// Load reads the registry's layout, skips dot files and the files beside the
// kinds' folders, and sorts by kind then name.
func TestLoadFixtureRegistry(t *testing.T) {
	s, err := Load(os.DirFS("testdata/registry"), SourceBuiltin)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range s.List("") {
		names = append(names, p.Package+":"+p.Source)
	}
	if got := strings.Join(names, " "); got != "test_lead:builtin test_plain:builtin github:builtin "+
		"builder:framework organiser:framework poster:framework read_only:framework" {
		t.Fatalf("loaded %s", got)
	}
	if len(s.List(KindProgram)) != 0 || len(s.List(KindAgent)) != 2 || len(s.List(KindIntegration)) != 1 || len(s.List(KindPolicy)) != len(Presets()) {
		t.Fatal("by kind")
	}
	p, ok := s.Get(KindAgent, "test_lead")
	if !ok || p.FirstLine() != "Leads a test team." || p.Version != 3 {
		t.Fatalf("get: %+v %v", p, ok)
	}
	if _, ok := s.Get(KindProgram, "test_lead"); ok {
		t.Fatal("found under another kind")
	}
	var none *Set
	if none.List("") != nil {
		t.Fatal("a nil set lists something")
	}
}

// A refused file stops the load, named.
func TestLoadRefusesABadFile(t *testing.T) {
	for _, c := range []struct {
		files fstest.MapFS
		want  string
	}{
		{fstest.MapFS{"agents/test_one.yaml": {Data: []byte(strings.Replace(good, "kind: agent", "kind: program", 1))}}, "agents/test_one.yaml: kind: kind program is not supported yet"},
		{fstest.MapFS{"programs/test_one.yaml": {Data: []byte(good)}}, "programs/test_one.yaml: kind: is agent"},
		{fstest.MapFS{"agents/notes.txt": {Data: []byte("x")}}, "ends in .yaml"},
		{fstest.MapFS{"agents/sub/test_one.yaml": {Data: []byte(good)}}, "package files only"},
	} {
		if _, err := Load(c.files, SourceBuiltin); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v, want %q", err, c.want)
		}
	}
}

// A source build that was not packed carries none of the registry's
// packages: only the framework's four policy presets.
func TestBuiltinUnpacked(t *testing.T) {
	s, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("dist/agents"); err == nil {
		t.Skip("this tree is packed (tools/pack-registry.sh)")
	}
	if all, pol := s.List(""), s.List(KindPolicy); len(all) != len(Presets()) || len(pol) != len(Presets()) {
		t.Fatalf("an unpacked build lists %d built-ins, %d of them policies; want the %d presets only", len(all), len(pol), len(Presets()))
	}
}

func raw(m map[string]string) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for k, v := range m {
		out[k], _ = json.Marshal(v)
	}
	return out
}

// FillAgent puts each input's value where the spec names it; a wrong or
// missing input is refused with with.<name>.
func TestFillAgent(t *testing.T) {
	s, err := Load(os.DirFS("testdata/registry"), SourceBuiltin)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := s.Get(KindAgent, "test_lead")
	f, r := FillAgent(p, raw(map[string]string{"harness": "codex", "model": "gpt-5"}))
	if r != nil {
		t.Fatal(r)
	}
	if f.Fields.Harness != "codex" || f.Fields.Model != "gpt-5" || f.Fields.Mode != "direct" || f.Fields.Name != "Test lead" ||
		f.Fields.Description == nil || !strings.Contains(*f.Fields.Description, "starts one agent per part") ||
		f.Inputs["harness"] != "harness" || f.Inputs["model"] != "model" {
		t.Fatalf("filled %+v %v", f.Fields, f.Inputs)
	}
	// An optional input not given leaves its field out.
	f, r = FillAgent(p, raw(map[string]string{"harness": "claude"}))
	if r != nil || f.Fields.Model != "" {
		t.Fatalf("no model: %+v %v", f.Fields, r)
	}
	for _, c := range []struct {
		with  map[string]json.RawMessage
		field string
	}{
		{raw(nil), "with.harness"},
		{raw(map[string]string{"harness": "agy"}), "with.harness"},
		{raw(map[string]string{"harness": "claude", "colour": "red"}), "with.colour"},
		{map[string]json.RawMessage{"harness": json.RawMessage(`1`)}, "with.harness"},
		{map[string]json.RawMessage{"harness": json.RawMessage(`null`)}, "with.harness"},
	} {
		_, r := FillAgent(p, c.with)
		if r == nil || r.Field != c.field {
			t.Errorf("with %s: %v, want field %s", c.with, r, c.field)
		}
	}
	plain, _ := s.Get(KindAgent, "test_plain")
	if _, r := FillAgent(plain, raw(map[string]string{"x": "y"})); r == nil || r.Field != "with.x" || !strings.Contains(r.Why, "takes no inputs") {
		t.Errorf("an input to a package with none: %v", r)
	}
}

// A package or a create with several faults is refused for the same one on
// every run: the first unused input by name, and the first of the caller's
// inputs by name. A map's order is not that, so one run is not enough.
func TestRefusalIsTheSameEveryRun(t *testing.T) {
	unused := strings.Replace(good, "    harness: {type: string}\n",
		"    harness: {type: string}\n    zeta: {type: string}\n    beta: {type: string}\n    alpha: {type: string}\n", 1)
	p, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	with := raw(map[string]string{"zeta": "x", "beta": "x", "alpha": "x"})
	for i := 0; i < 50; i++ {
		_, err := Parse([]byte(unused))
		if r := refusal(t, err); r.Field != "inputs.properties.alpha" {
			t.Fatalf("run %d: refused %s, want inputs.properties.alpha", i, r.Field)
		}
		if _, r := FillAgent(p, with); r == nil || r.Field != "with.alpha" {
			t.Fatalf("run %d: refused %v, want with.alpha", i, r)
		}
	}
}

func TestFirstLine(t *testing.T) {
	for in, want := range map[string]string{"": "", "one": "one", "\n  one \r\ntwo": "one", "one\n\nthree": "one"} {
		if got := FirstLine(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// An integration package fixes all its integration is: Integration makes it from
// the package alone, and the check refuses inputs and any expression.
func TestIntegrationPackage(t *testing.T) {
	data, err := os.ReadFile("testdata/registry/integrations/github.yaml")
	if err != nil {
		t.Fatal(err)
	}
	set, err := Load(os.DirFS("testdata/registry"), SourceBuiltin)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.Integration("gitlab"); ok {
		t.Fatal("an integration of no package")
	}
	rec, ok := set.Integration("github")
	if !ok {
		t.Fatal("no github")
	}
	kinds := map[string]string{}
	for _, tool := range rec.MCP.Tools {
		kinds[tool.Name] = tool.Kind
	}
	// git is the git form, which names no branch: what a push may do is
	// GitHub's to say. The package has no http form.
	if rec.Name != "github" || rec.Secret != "integration/github" || rec.From.Package != "github" || rec.From.Version != 7 ||
		rec.MCP.Endpoint != "https://api.githubcopilot.com/mcp/" || rec.MCP.Repository != "{owner}/{repo}" || rec.HTTP != nil ||
		rec.Git == nil || rec.Git.Endpoint != "https://github.com" || rec.Git.User != "x-access-token" ||
		kinds["create_pull_request"] != "tool:send" || kinds["get_job_logs"] != "tool:read" || kinds["update_pull_request"] != "" ||
		kinds["merge_pull_request"] != "" || kinds["push_files"] != "" || kinds["create_branch"] != "" {
		t.Fatalf("made %+v %+v %+v", rec, rec.MCP, rec.Git)
	}
	// Each is a new one: what one caller writes into it is not in the next.
	rec.MCP.Tools[0].Inputs = map[string]any{}
	if again, _ := set.Integration("github"); again.MCP.Tools[0].Inputs != nil {
		t.Error("two callers share one integration")
	}
	const inputs = "inputs:\n  type: object\n  properties:\n    at: {type: string, default: https://github.com}\nspec:\n"
	for _, c := range []struct{ name, from, to, field string }{
		{"a credential header", "X-MCP-Tools:", "Authorization:", "spec.mcp.headers.Authorization"},
		{"a header named as a secret", "X-MCP-Tools:", "X-Api-Key:", "spec.mcp.headers.X-Api-Key"},
		{"a kind it does not know", "get_me: tool:read", "get_me: tool:admin", "spec.mcp.tools.get_me"},
		{"a branch list, which no git form has", "    user: x-access-token\n", "    user: x-access-token\n    push: [refs/heads/agent/*]\n", "spec"},
		{"a user it does not take", "user: x-access-token", "user: a:b", "spec.git.user"},
		{"inputs", "spec:\n", inputs, "inputs"},
		{"an input for an address", "endpoint: https://github.com", "endpoint: $inputs.at", "spec.git.endpoint"},
		{"an input for a header", "X-MCP-Tools: get_me", "X-MCP-Tools: $inputs.tools", "spec.mcp.headers.X-MCP-Tools"},
		{"an http address off loopback", "https://api.githubcopilot.com", "http://api.githubcopilot.com", "spec.mcp.endpoint"},
		{"a field its mcp has not", "    repository:", "    checks: {}\n    repository:", "spec"},
		{"a repository that names no argument", "\"{owner}/{repo}\"", "owner/repo", "spec.mcp.repository"},
		{"a name of its own", "  name: github\n", "  name: hub\n", "spec.name"},
		{"no credential, with git", "    repository:", "    auth: none\n    repository:", "spec.mcp.auth"},
		{"a field no integration has", "  title: GitHub\n", "  title: GitHub\n  agents: [builder]\n", "spec"},
	} {
		_, err := Parse([]byte(strings.Replace(string(data), c.from, c.to, 1)))
		if err == nil {
			t.Errorf("%s: taken", c.name)
			continue
		}
		if r := refusal(t, err); r.Field != c.field {
			t.Errorf("%s: field %q (%v), want %q", c.name, r.Field, r, c.field)
		}
	}
}
