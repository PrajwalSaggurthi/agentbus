package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	gobuild "go/build"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/staysup/agentbus/credentials"
	"github.com/staysup/agentbus/harness"
)

const module = "github.com/staysup/agentbus"

// The package rule of one program: control and each machine's runner in one
// codebase. Control
// (api, jobs, queue, agents, store, the gateway, replay, settings) keeps the
// record, the queue, the settings and the saved agents, and never touches a
// person's folder: it knows a folder by its reference only. The folder side
// (folders, connector) reads and writes the person's folders. The runner
// side (runner, run, isolation) works in copies, and never imports the
// folder side: each machine's runner reaches it through interfaces the
// command wires (plans/IDENTITIES.md and plans/ARCHITECTURE.md in the
// notes).
//
// Within that: harness, what differs per harness, settings, the person's
// settings, and tokenshape, the shapes of AgentBus's tokens, are at the
// bottom and use nothing of the module; the gateway and the record know
// nothing about jobs; run, which starts one turn, knows nothing about queues
// or saved agents; agents, the saved agents, may use run and nothing of the
// queue side; isolation, the session's copies, may use workspace and
// nothing of the turn or queue side; the queue may use run and workspace,
// never the reverse. folders, a machine's folders by path, uses nothing
// of the module, and the control side (api, jobs, queue, agents, store, the
// gateway, replay, settings) never uses it: control knows a folder by its
// reference only (plans/IDENTITIES.md in the notes).
// Checked over every import, direct or not.
func TestPackageLayers(t *testing.T) {
	t.Parallel()
	jobSide := []string{"queue", "jobs", "runner"}
	controlSide := controlPackages
	for _, c := range []struct {
		pkgs      []string // these packages, and every subpackage
		mayNotUse []string
	}{
		{[]string{"harness"}, anything},
		{[]string{"settings"}, anything},
		// tokenshape, the shapes of the tokens AgentBus mints, uses nothing
		// of the module: the gateway's guard and the secret store's Sender
		// both read it, and credentials sits below the gateway.
		{[]string{"tokenshape"}, anything},
		{[]string{"gateway", "adapter", "event", "cost", "replay", "store", "body", "logfile"},
			append([]string{"run", "agents", "workspace", "isolation", "api"}, jobSide...)},
		{[]string{"run"}, append([]string{"agents", "workspace", "isolation", "api"}, jobSide...)},
		{[]string{"agents"}, append([]string{"workspace", "isolation", "api"}, jobSide...)},
		// packages, the package record and its one check, may use agents
		// for the agent kind's check, and nothing of the queue side, the
		// API or a folder.
		{[]string{"packages"}, append([]string{"workspace", "isolation", "api", "folders", "connector"}, jobSide...)},
		{[]string{"workspace"}, append([]string{"run", "agents", "isolation", "api"}, jobSide...)},
		{[]string{"isolation"}, append([]string{"run", "agents", "api", "gateway", "adapter", "event", "cost", "replay",
			"store", "body", "logfile", "harness", "settings"}, jobSide...)},
		{[]string{"queue"}, []string{"jobs", "runner", "api"}},
		{[]string{"jobs"}, []string{"runner", "api"}},
		{[]string{"runner"}, []string{"api"}},
		{[]string{"folders"}, anything},
		{controlSide, []string{"folders", "connector", "isolation", "runner"}},
		// The folder side uses the queue's types for its answers (and
		// through them harness), and nothing of the runner side or of the
		// record.
		{[]string{"connector"}, []string{"run", "agents", "isolation", "api", "gateway", "adapter", "event",
			"cost", "replay", "store", "body", "logfile", "settings", "cmd", "jobs", "runner"}},
		{[]string{"isolation", "run"}, []string{"folders", "connector"}},
		{[]string{"runner"}, []string{"connector"}},
		// applied, a workspace's applied state and its fold, uses nothing of
		// the module: the record folds it, the queue holds it, and the folder
		// side, which uses the queue's types, must not reach the record.
		{[]string{"applied"}, anything},
		// credentials, where control's gateway gets a credential, uses
		// nothing of the module but redact, clock and tokenshape: the
		// redactor learns each secret it keeps, so the secret is hidden in
		// any text, and the Sender sends no AgentBus token to a vendor.
		{[]string{"credentials"}, append([]string{"harness", "run", "agents", "workspace", "isolation", "api", "gateway", "adapter", "event",
			"cost", "replay", "store", "body", "logfile", "settings", "cmd", "folders", "connector", "blobs"}, jobSide...)},
		// integration, the integrations block, uses credentials (the one
		// place a secret goes on a call) and redact, and nothing of the
		// turn, queue, record or folder side: it is control's edge to
		// another service.
		{[]string{"integration"}, append([]string{"harness", "run", "agents", "workspace", "isolation", "api", "gateway", "adapter", "event",
			"cost", "replay", "store", "body", "logfile", "settings", "cmd", "folders", "connector", "blobs", "toolreg", "packages"}, jobSide...)},
		// models, the lists of models control reads, uses nothing of the
		// module.
		{[]string{"models"}, anything},
		// netjail, which closes an agent off from the network, uses
		// nothing of the module.
		{[]string{"netjail"}, anything},
		// homefiles, which copies the policy's home_files into a session's
		// home, uses nothing of the module.
		{[]string{"homefiles"}, anything},
		{[]string{"blobs"}, anything},
		// wall, the wall around a turn's processes, uses nothing of the
		// module but proctag (a turn's tag passes the wall), and only the
		// runner side uses it: control knows a wall by its level and the
		// runner's report, never builds one.
		{[]string{"wall"}, append([]string{"harness", "run", "agents", "workspace", "isolation", "api", "gateway", "adapter", "event",
			"cost", "replay", "store", "body", "logfile", "settings", "cmd", "folders", "connector", "blobs", "credentials", "netjail",
			"homefiles", "applied", "models", "ids"}, jobSide...)},
		{controlSide, []string{"wall"}},
		// testwait, the one way a test waits, proctest, how a test reads a
		// process's state, racetest, the race setting of a test's
		// children, and testchild, the stacks of a test's children, use
		// nothing of the module, so every package's tests may use them.
		{[]string{"testwait", "proctest", "racetest", "testchild"}, anything},
		// proctag, a turn's tag on its processes, uses nothing of the
		// module, so every package may use it.
		{[]string{"proctag"}, anything},
		// brand, the brand kit's icons, uses nothing of the module, so
		// every package may use it.
		{[]string{"brand"}, anything},
		// redact, the one redactor of secrets in text, uses nothing of the
		// module, so every package may use it.
		{[]string{"redact"}, anything},
		// clock, the one way product code reads the time, uses nothing of
		// the module, so every package may use it.
		{[]string{"clock"}, anything},
	} {
		for _, top := range c.pkgs {
			pkgs := packagesUnder(t, top)
			if len(pkgs) == 0 {
				t.Fatalf("no package %s: the rule would check nothing", top)
			}
			for _, pkg := range pkgs {
				for _, dep := range deps(t, pkg) {
					for _, bad := range c.mayNotUse {
						if bad == anything[0] {
							if dep != module+"/"+top && !strings.HasPrefix(dep, module+"/"+top+"/") {
								t.Errorf("%s uses %s", strings.TrimPrefix(pkg, module+"/"), strings.TrimPrefix(dep, module+"/"))
							}
							continue
						}
						if dep == module+"/"+bad || strings.HasPrefix(dep, module+"/"+bad+"/") {
							t.Errorf("%s uses %s", strings.TrimPrefix(pkg, module+"/"), strings.TrimPrefix(dep, module+"/"))
						}
					}
				}
			}
		}
	}
}

// anything, as a row's mayNotUse, is every package of the module outside
// the package's own tree: a package that uses nothing of the module says so
// with it, so a package added later is never missing from its list.
var anything = []string{"*"}

// controlPackages are the control side: they never touch a person's folder.
var controlPackages = []string{"api", "jobs", "queue", "agents", "packages", "store", "gateway", "replay", "settings", "credentials", "models", "integration"}

// The calls that touch files or start programs. A control package makes
// none of them, but where an entry of controlAllowed names it: its own data
// folder's files (the record, the saved agents, the settings). The list only
// shrinks: an entry no call needs any more fails the test, so it is removed.
var touchCalls = map[string][]string{
	"os": {"Stat", "Lstat", "Open", "OpenFile", "ReadDir", "ReadFile", "OpenRoot", "OpenInRoot", "Readlink", "Remove", "RemoveAll",
		"Mkdir", "MkdirAll", "MkdirTemp", "WriteFile", "Rename", "Chmod", "Chtimes", "Chown", "Lchown", "Symlink", "Link",
		"Create", "CreateTemp", "Truncate", "StartProcess", "DirFS", "CopyFS"},
	"path/filepath": {"EvalSymlinks", "Walk", "WalkDir", "Glob"},
	"os/exec":       {"Command", "CommandContext", "LookPath"},
	"syscall":       {"Exec", "ForkExec", "Open", "Stat", "Lstat"},
	// The same calls through x/sys, which a package may use in place of
	// syscall (the login's terminal opens /dev/ptmx that way).
	"golang.org/x/sys/unix": {"Exec", "Open", "Openat", "Stat", "Lstat", "Unlink", "Rmdir", "Mkdir", "Rename", "Renameat", "Clonefile", "Clonefileat"},
}

// controlAllowed are "file function package.call" in control packages that
// may touch files: each reads or writes the control plane's own data
// folder, never a person's.
var controlAllowed = []string{
	// The subscriptions folder is never opened since 0.7.1: the key files
	// kept there before, and the token files a Connect kept before 0.6.11,
	// stay as they are.
	// Control's secret store: one file per secret in the secrets folder of
	// its data folder (credentials.Files).
	"credentials/secrets.go Files.read os.Lstat",
	"credentials/secrets.go Files.read os.ReadFile",
	"credentials/secrets.go Files.List os.ReadDir",
	"credentials/secrets.go Files.Set os.Remove",
	"credentials/secrets.go Files.Set os.Rename",
	"credentials/secrets.go Files.linkAside os.Link",
	"credentials/secrets.go Files.moveAside os.Rename",
	"credentials/secrets.go Files.undo os.Rename",
	"credentials/secrets.go Files.undo os.Remove",
	"credentials/secrets.go Files.drop os.Remove",
	"credentials/secrets.go Files.Remove os.Rename",
	"credentials/secrets.go Files.tidy os.ReadDir",
	"credentials/secrets.go Files.tidy os.Remove",
	"credentials/secrets.go Files.temp os.MkdirAll",
	"credentials/secrets.go Files.temp os.Chmod",
	"credentials/secrets.go Files.temp os.CreateTemp",
	"credentials/secrets.go Files.temp os.Remove",
	"settings/files.go Files.write filepath.EvalSymlinks",
	"settings/files.go Files.write os.CreateTemp",
	"settings/files.go Files.write os.Remove",
	"settings/files.go Files.write os.Rename",
	"settings/files.go Files.write os.Stat",
	"settings/files.go isDir os.Stat",
	"settings/files.go makeStarter os.OpenFile",
	"settings/files.go readFile os.Lstat",
	"settings/files.go readFile os.ReadFile",
	"store/store.go Open os.OpenFile",
	// The record's size: its file and write-ahead log.
	"store/size.go Store.Size os.Stat",
	// None for the stores (stores, below): each works only through the
	// os.Root the command hands it.
}

// gitLibrary says path is a library that reads git's own formats: its
// protocol, packs or objects. By a part of the path that names git, so one
// not known today is seen too; a host such as github.com is not such a part.
func gitLibrary(path string) bool {
	for _, part := range strings.Split(path, "/") {
		if p := strings.ToLower(part); p == "git" || strings.HasPrefix(p, "go-git") || strings.HasPrefix(p, "git-") || strings.HasPrefix(p, "git2go") ||
			strings.HasPrefix(p, "gitprotocol") || strings.HasPrefix(p, "go-billy") {
			return true
		}
	}
	return false
}

// No package of the module imports a git library, its tests neither (his
// decision, 2026-12-23): a turn's git reaches a git host through a plain
// pass-through, and the host decides what is allowed. AgentBus never reads
// git's protocol. go.mod is held to it too, so none waits there unused.
func TestNoPackageImportsAGitLibrary(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]bool{
		"github.com/go-git/go-git/v6/plumbing": true, "github.com/go-git/go-billy/v6": true, "github.com/libgit2/git2go/v34": true,
		"gopkg.in/src-d/go-git.v4": true, "code.gitea.io/gitea/modules/git": true, "github.com/git-lfs/pktline": true,
		module + "/integration": false, "github.com/staysup/agentbus/gateway": false, "net/http": false,
	} {
		if gitLibrary(path) != want {
			t.Errorf("gitLibrary(%s) is %v", path, !want)
		}
	}
	seen := 0
	for _, pkg := range packagesUnder(t, ".") {
		dir := filepath.Join(root(t), filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(pkg, module), "/")))
		for _, goos := range []string{"linux", "darwin"} {
			ctx := gobuild.Default
			ctx.GOOS = goos
			ctx.BuildTags = []string{"integration"}
			bp, err := ctx.ImportDir(dir, 0)
			if err != nil {
				var none *gobuild.NoGoError
				if errors.As(err, &none) {
					continue
				}
				t.Fatalf("%s: %v", pkg, err)
			}
			for _, imp := range slices.Concat(bp.Imports, bp.TestImports, bp.XTestImports) {
				seen++
				if gitLibrary(imp) {
					t.Errorf("%s imports %s: no package reads git's protocol; the edge passes it on (integration/git.go)", strings.TrimPrefix(pkg, module+"/"), imp)
				}
			}
		}
	}
	if seen == 0 {
		t.Fatal("no import was read: the rule sees nothing")
	}
	mod, err := os.ReadFile(filepath.Join(root(t), "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(mod), "\n") {
		if f := strings.Fields(line); len(f) > 1 && strings.Contains(f[0], ".") && gitLibrary(f[0]) {
			t.Errorf("go.mod requires %s, a git library", f[0])
		}
	}
}

// Control never touches a person's folder: no control package calls a
// function that reads or writes files or starts a program, but those its
// own data folder needs (controlAllowed). An import rule cannot see an
// os.Stat on a folder; this reads every call.
// Only tests use racetest: no product package imports it, directly or
// through another, and no product file names GORACE, so the race setting a
// test gives its children never reaches a real agent's environment.
// walltest, which only tests import, starts a test binary with it.
func TestOnlyTestsUseRacetest(t *testing.T) {
	t.Parallel()
	const racetest = module + "/racetest"
	for _, pkg := range packagesUnder(t, ".") {
		if pkg == racetest || pkg == module+"/wall/walltest" {
			continue
		}
		if slices.Contains(deps(t, pkg), racetest) {
			t.Errorf("%s uses racetest, which is for tests only", pkg)
		}
		dir := filepath.Join(root(t), filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(pkg, module), "/")))
		bp, err := gobuild.ImportDir(dir, 0)
		if err != nil {
			t.Fatalf("%s: %v", pkg, err)
		}
		for _, name := range slices.Concat(bp.GoFiles, bp.CgoFiles, bp.IgnoredGoFiles) {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "GORACE") {
				t.Errorf("%s/%s names GORACE: only tests set it, through racetest", pkg, name)
			}
		}
	}
}

func TestControlTouchesNoFolder(t *testing.T) {
	t.Parallel()
	var calls []string
	for _, top := range controlPackages {
		for _, pkg := range packagesUnder(t, top) {
			if storeOf(pkg) == "" {
				calls = append(calls, touches(t, pkg)...)
			}
		}
	}
	calls = append(calls, storeTouches(t)...)
	for _, e := range touchFailures(calls, controlAllowed) {
		t.Error(e)
	}
}

// touchFailures are the calls allowed does not list, and the entries of
// allowed no call needs: the list only shrinks.
func touchFailures(calls, allowed []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, call := range calls {
		if seen[call] {
			continue
		}
		seen[call] = true
		if slices.Contains(allowed, call) {
			continue
		}
		if storeOf(module+"/"+path.Dir(strings.Fields(call)[0])) != "" {
			out = append(out, call+": a store touches a file by path, or by what is not its folder; go through the os.Root the command hands it (stores)")
		} else {
			out = append(out, call+": a control package touches files or starts a program; the folder side does that, a store keeps control's own state (stores), or add it to controlAllowed if it is the data folder's own")
		}
	}
	for _, a := range allowed {
		if !seen[a] {
			out = append(out, "controlAllowed lists "+a+", which no call needs any more: remove it")
		}
	}
	return out
}

// The check itself must see a call: the folder side makes many.
func TestControlTouchesSeesCalls(t *testing.T) {
	t.Parallel()
	calls := touches(t, module+"/connector")
	found := false
	for _, c := range calls {
		if strings.HasSuffix(c, " os.OpenRoot") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the connector's calls %v lack os.OpenRoot", calls)
	}
}

// touches are the calls of touchCalls in pkg's files, tests left out, as
// "file function package.call" with the file from the module's folder.
func touches(t *testing.T, pkg string) []string {
	t.Helper()
	dir := filepath.Join(root(t), filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(pkg, module), "/")))
	// The files of every system a release is built for, whichever this
	// machine is, so an entry of controlAllowed in a _linux file holds on
	// a Mac too.
	var names []string
	got := map[string]bool{}
	for _, goos := range []string{"linux", "darwin"} {
		ctx := gobuild.Default
		ctx.GOOS = goos
		bp, err := ctx.ImportDir(dir, 0)
		if err != nil {
			t.Fatalf("%s: %v", pkg, err)
		}
		for _, name := range append(append([]string{}, bp.GoFiles...), bp.CgoFiles...) {
			if !got[name] {
				got[name] = true
				names = append(names, name)
			}
		}
	}
	var out []string
	for _, name := range names {
		fs := token.NewFileSet()
		f, err := parser.ParseFile(fs, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		local := map[string]string{} // the name a file gives an import, to its path
		for _, im := range f.Imports {
			p := strings.Trim(im.Path.Value, `"`)
			n := path.Base(p)
			if im.Name != nil {
				n = im.Name.Name
			}
			local[n] = p
		}
		rel, _ := filepath.Rel(root(t), filepath.Join(dir, name))
		rel = filepath.ToSlash(rel)
		for _, d := range f.Decls {
			fn := "init"
			if fd, ok := d.(*ast.FuncDecl); ok {
				fn = fd.Name.Name
				if fd.Recv != nil && len(fd.Recv.List) > 0 {
					rt := fd.Recv.List[0].Type
					if st, ok := rt.(*ast.StarExpr); ok {
						rt = st.X
					}
					if id, ok := rt.(*ast.Ident); ok {
						fn = id.Name + "." + fn
					}
				}
			}
			ast.Inspect(d, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				p, ok := local[id.Name]
				if !ok {
					return true
				}
				for _, c := range touchCalls[p] {
					if sel.Sel.Name == c {
						out = append(out, rel+" "+fn+" "+path.Base(p)+"."+c)
					}
				}
				return true
			})
		}
	}
	return out
}

// The test itself must see a breach: run importing queue would be one.
func TestPackageLayersSeesTheGraph(t *testing.T) {
	t.Parallel()
	got := deps(t, module+"/runner")
	for _, want := range []string{module + "/run", module + "/queue", module + "/store"} {
		if i := sort.SearchStrings(got, want); i == len(got) || got[i] != want {
			t.Fatalf("runner's imports %v lack %s", got, want)
		}
	}
}

// root is the module's folder: a test runs in its package's folder,
// cmd/agentbus.
func root(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return realPath(t, dir)
}

// packagesUnder lists the module's packages at dir and at every depth below
// it. Folders Go's own tools skip (_ or . first, and testdata) are skipped.
func packagesUnder(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	top := filepath.Join(root(t), dir)
	err := filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		if name := d.Name(); path != top && (strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") || name == "testdata") {
			return filepath.SkipDir
		}
		if matches, _ := filepath.Glob(filepath.Join(path, "*.go")); len(matches) > 0 {
			rel, _ := filepath.Rel(root(t), path)
			out = append(out, module+"/"+filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return out
}

// deps lists every package of the module that pkg imports, directly or not,
// sorted. Test files do not count.
func deps(t *testing.T, pkg string) []string {
	t.Helper()
	seen := map[string]bool{}
	var walk func(string)
	walk = func(p string) {
		dir := filepath.Join(root(t), filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(p, module), "/")))
		bp, err := gobuild.ImportDir(dir, 0)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for _, imp := range bp.Imports {
			if (imp == module || strings.HasPrefix(imp, module+"/")) && !seen[imp] {
				seen[imp] = true
				walk(imp)
			}
		}
	}
	walk(pkg)
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// No turn may edit the OpenRouter key set in Settings, as no turn may edit
// a subscription's sign-in: both are in the paths every turn is denied.
func TestSubscriptionsProtectedHoldsTheKey(t *testing.T) {
	t.Parallel()
	subs := subscriptionStore(t.TempDir())
	got := subscriptionsProtected(subs)
	for _, name := range credentials.KeyNames {
		key, err := subs.KeyFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(got, key) {
			t.Errorf("%s's key is not protected: %v", name, got)
		}
	}
	if !slices.Contains(got, filepath.Join(subs.Dir, "claude.json")) {
		t.Fatalf("protected: %v", got)
	}
	// Every harness's access api names a key that can be set.
	for _, h := range harness.All() {
		if k := h.Info().APIKey; k != nil && !slices.Contains(credentials.KeyNames, k.Name) {
			t.Errorf("%s names key %s, which cannot be set", h.Info().Name, k.Name)
		}
	}
}

// dbOpens are the calls that open a service's database, by package: queue
// (jobs.db), store (the record, events.db) and settings (settings.db). Each
// one writes as it opens (its schema, its owner, its default rows), so an
// open is a write, whatever the test then does with it. database/sql's Open
// is one too, unless its address asks for a read-only connection.
var dbOpens = map[string][]string{
	"queue":    {"Open"},
	"store":    {"Open"},
	"settings": {"Open", "OpenDB"},
	"sql":      {"Open"},
}

// serviceStarts are the test helpers that start a service, in this process
// or another: from one of them on, a database of the test's may be a
// running service's.
var serviceStarts = []string{"startProc", "startUp", "spawn", "spawnCmd", "startServer", "startServerEnv",
	"startServerUpstream", "runService", "runServiceWith", "startT", "startService", "addRunner",
	"startNoSecrets", "newUnrecordedCopy", "restart", "startersService"}

// serviceEnds are the method names after which a test's service has
// ended: a service's or a test process's stop, a runner's kill. A receive
// from a .done channel ends one too.
var serviceEnds = []string{"stop", "kill"}

// TestNoTestWritesARunningServicesDatabase holds every test file of this
// package to one rule: a test never writes the database of a service that
// is running. A second writer of jobs.db can be refused at once by SQLite
// (SQLITE_BUSY_SNAPSHOT, past busy_timeout: 3dd2155), and its write lands
// between two of the service's own, which the service never planned for
// (TestXProcNoteLife's notes, flaky through 12-08). A test goes through the
// API, opens the database while its service is stopped (in a whileStopped
// callback, or after the service's stop), opens it before any service
// starts, or reads it read-only.
func TestNoTestWritesARunningServicesDatabase(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, name := range files {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		found = append(found, runningDBWrites(fset, f)...)
	}
	sort.Strings(found)
	for _, w := range found {
		t.Errorf("%s: opens a database while a service the test started may run: go through the API, open it in whileStopped or after the service's stop, or read it read-only (mode=ro)", w)
	}
}

// runningDBWrites lists, as "file:line: pkg.Call", each dbOpens call in f
// that is not read-only, not inside a whileStopped callback, and comes
// after a serviceStarts call with no service end since, in the functions
// that hold it (the innermost and those around it, in source order).
func runningDBWrites(fset *token.FileSet, f *ast.File) []string {
	names := map[string]string{} // the name each package is imported under
	for _, im := range f.Imports {
		p := strings.Trim(im.Path.Value, `"`)
		base := path.Base(p)
		if p == "database/sql" {
			base = "sql"
		} else if !strings.HasPrefix(p, module+"/") {
			continue
		}
		if _, ok := dbOpens[base]; !ok {
			continue
		}
		name := base
		if im.Name != nil {
			name = im.Name.Name
		}
		names[name] = base
	}
	var out []string
	// marks are the starts (true) and ends (false) of services seen so far
	// in the functions that hold the node being read, in source order. A
	// function's own marks go when it is left.
	type mark struct {
		pos   token.Pos
		start bool
	}
	var marks []mark
	var walk func(n ast.Node, safe bool)
	walk = func(n ast.Node, safe bool) {
		ast.Inspect(n, func(m ast.Node) bool {
			switch m := m.(type) {
			case *ast.FuncDecl:
				if m.Body != nil {
					keep := len(marks)
					walk(m.Body, false)
					marks = marks[:keep]
				}
				return false
			case *ast.FuncLit:
				keep := len(marks)
				walk(m.Body, safe)
				marks = marks[:keep]
				return false
			case *ast.DeferStmt:
				// A deferred stop runs only when the function returns, so
				// it ends nothing at the line it is written on. Its
				// arguments and receiver are evaluated there, so they are
				// read; a deferred func literal's marks go when it is left.
				for _, a := range m.Call.Args {
					walk(a, safe)
				}
				walk(m.Call.Fun, safe)
				return false
			case *ast.UnaryExpr:
				if sel, ok := m.X.(*ast.SelectorExpr); ok && m.Op == token.ARROW && sel.Sel.Name == "done" {
					marks = append(marks, mark{m.Pos(), false})
				}
			case *ast.CallExpr:
				fun := ""
				switch f := m.Fun.(type) {
				case *ast.Ident:
					fun = f.Name
				case *ast.SelectorExpr:
					fun = f.Sel.Name
				}
				if fun == "whileStopped" {
					for _, a := range m.Args {
						if lit, ok := a.(*ast.FuncLit); ok {
							keep := len(marks)
							walk(lit.Body, true)
							marks = marks[:keep]
						} else {
							walk(a, safe)
						}
					}
					return false
				}
				// The arguments first: a start's own arguments run before it.
				for _, a := range m.Args {
					walk(a, safe)
				}
				switch {
				case slices.Contains(serviceStarts, fun):
					marks = append(marks, mark{m.Pos(), true})
				case slices.Contains(serviceEnds, fun):
					marks = append(marks, mark{m.Pos(), false})
				case isDBOpen(m, names) && !safe && !readOnly(m) && len(marks) > 0 && marks[len(marks)-1].start:
					sel := m.Fun.(*ast.SelectorExpr)
					p := fset.Position(m.Pos())
					out = append(out, p.Filename+":"+strconv.Itoa(p.Line)+": "+sel.X.(*ast.Ident).Name+"."+sel.Sel.Name)
				}
				walk(m.Fun, safe)
				return false
			}
			return true
		})
	}
	walk(f, false)
	return out
}

func isDBOpen(call *ast.CallExpr, names map[string]string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	pkg, ok := names[id.Name]
	return ok && slices.Contains(dbOpens[pkg], sel.Sel.Name)
}

// readOnly says whether call opens its database read-only: an address that
// asks for mode=ro or query_only.
func readOnly(call *ast.CallExpr) bool {
	ro := false
	for _, a := range call.Args {
		ast.Inspect(a, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING &&
				(strings.Contains(lit.Value, "mode=ro") || strings.Contains(lit.Value, "query_only(1)")) {
				ro = true
			}
			return true
		})
	}
	return ro
}

// The check itself must see a write: an open after a start, and not one
// before any start, after a stop, in whileStopped, or read-only. A
// deferred stop or kill ends nothing before the function returns.
func TestNoTestWritesARunningServicesDatabaseSeesAWrite(t *testing.T) {
	t.Parallel()
	src := `package main
import (
	"database/sql"
	"github.com/staysup/agentbus/queue"
)
func TestA(t *testing.T) {
	queue.Open("before", nil, "")
	x := startServer(t)
	queue.Open("running", nil, "")
	sql.Open("sqlite", "file:x?mode=ro")
	x.whileStopped(func() { queue.Open("stopped", nil, "") })
	t.Run("in", func(t *testing.T) { queue.Open("running too", nil, "") })
	x.stop()
	queue.Open("after", nil, "")
}
func TestB(t *testing.T) {
	x := startServer(t)
	defer x.stop()
	defer func() { x.kill() }()
	queue.Open("running, its stop deferred", nil, "")
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "a_test.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(runningDBWrites(fset, f), "; ")
	if want := "a_test.go:9: queue.Open; a_test.go:12: queue.Open; a_test.go:20: queue.Open"; got != want {
		t.Fatalf("found %q, want %q", got, want)
	}
}

// Control keeps state only through stores (DESIGN_store_adapters.md in the
// notes): a store is one package that owns one folder of control's data
// folder, and is the only code that reads or writes it. The command opens
// that folder once, as an os.Root (openStoreRoot), and hands the store the
// handle; os.Root refuses any name that leaves it, links too. The check
// holds a store to the ways of touching a file by path it lists: os's
// functions, syscall, unix, exec, ioutil and filepath's walks (storeDenied),
// but those controlAllowed still lists, and that list only shrinks. It does
// not see other libraries that open a path themselves (sql.Open,
// zip.OpenReader, http.Dir and the like). Every file of a store's folder must be one it read. The check reads the store's code type-checked, for each
// system a release is built for, so it sees a call by the object it names,
// whatever the code calls it: an import renamed or dotted, a function kept
// as a value, a method promoted from an embedded field. A call into another
// control package is that package's to answer for: its own calls are
// checked where it is.
//
// The folder is named here by the command's own constant, so it is named
// once, in the command.
var stores = []struct{ pkg, dir string }{
	// The integrations control keeps, written whole by rename.
	{"integration", integrationsDir},
}

// storeOf is the folder of the store that is package pkg, or "".
func storeOf(pkg string) string {
	for _, s := range stores {
		if pkg == module+"/"+s.pkg {
			return s.dir
		}
	}
	return ""
}

// storeDenied are what a store may not name, by package path: "*" is every
// object of the package (its types and their methods too), else the
// package-level names listed. os is osPure's, and every call of touchCalls
// is denied as well.
var storeDenied = map[string][]string{
	"os/exec":               {"*"},
	"syscall":               {"*"},
	"golang.org/x/sys/unix": {"*"},
	"io/ioutil":             {"*"},
	"plugin":                {"*"},
}

// osPure are the functions of package os a store may call: they look no
// path up. Every other function of os is denied in a store (os.Root's and
// os.File's methods are a handle's, and allowed).
var osPure = []string{"IsExist", "IsNotExist", "IsPermission", "IsTimeout", "NewSyscallError", "Getpid", "Getppid", "Getuid",
	"Geteuid", "Getgid", "Getegid", "Getpagesize", "Getenv", "LookupEnv", "Environ", "Expand", "ExpandEnv", "Hostname",
	"IsPathSeparator", "SameFile"}

// storeDenies says o is what a store may not name.
func storeDenies(o types.Object) bool {
	if o == nil || o.Pkg() == nil {
		return false
	}
	if fn, ok := o.(*types.Func); ok {
		o = fn.Origin()
	}
	p, name := o.Pkg().Path(), o.Name()
	top := o.Pkg().Scope().Lookup(name) == o
	if names, ok := storeDenied[p]; ok && slices.Contains(names, "*") {
		return true
	}
	if !top {
		return false
	}
	if _, fn := o.(*types.Func); fn && p == "os" && !slices.Contains(osPure, name) {
		return true
	}
	return slices.Contains(storeDenied[p], name) || slices.Contains(touchCalls[p], name)
}

// storeTouches type-checks every store, as built for each system a release
// is built for, and answers what each names of storeDenied, as touches
// does: "file function package.name". A store's file the check never read,
// on any of those systems, fails the test: go list leaves out a file of
// another build (import "C", a build tag), which a plain build may compile.
func storeTouches(t *testing.T) []string {
	t.Helper()
	var pkgs []string
	for _, s := range stores {
		pkgs = append(pkgs, module+"/"+s.pkg)
	}
	calls, read := typeStores(t, root(t), pkgs)
	for _, s := range stores {
		for _, f := range unread(t, filepath.Join(root(t), filepath.FromSlash(s.pkg)), read) {
			rel, _ := filepath.Rel(root(t), f)
			t.Errorf("%s: a store's file the check never read, on linux or darwin without cgo; a store's files build on every system, with no cgo and no tag of their own", filepath.ToSlash(rel))
		}
	}
	return calls
}

// typeStores types the packages pkgs of the module at top as stores, for
// each system a release is built for, and answers their calls of
// storeDenied and every file it read, by its full path.
func typeStores(t *testing.T, top string, pkgs []string) ([]string, map[string]bool) {
	t.Helper()
	top = realPath(t, top)
	var out []string
	read := map[string]bool{}
	for _, goos := range []string{"linux", "darwin"} {
		tr := typeTree(t, top, goos, pkgs...)
		for _, p := range pkgs {
			lp := tr.pkgs[p]
			var files []*ast.File
			for _, name := range lp.GoFiles {
				full := filepath.Join(lp.Dir, name)
				f, err := parser.ParseFile(tr.fset, full, nil, 0)
				if err != nil {
					t.Fatal(err)
				}
				files = append(files, f)
				read[full] = true
			}
			calls, err := storeCalls(tr.fset, tr, p, files, top)
			if err != nil {
				t.Fatalf("store %s for %s: %v", p, goos, err)
			}
			out = append(out, calls...)
		}
	}
	return out, read
}

// unread are the .go files in dir, tests left out, that read lacks, by
// their full paths. The folder is listed, never its build tags.
func unread(t *testing.T, dir string, read map[string]bool) []string {
	t.Helper()
	dir = realPath(t, dir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if full := filepath.Join(dir, name); !read[full] {
			out = append(out, full)
		}
	}
	return out
}

// realPath is dir with no symbolic link in it, as go list names a folder: on
// macOS a temp folder is reached through one, and a checkout may be.
func realPath(t *testing.T, dir string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// listedPkg is a package as go list describes it.
type listedPkg struct {
	ImportPath, Dir string
	GoFiles         []string
	ImportMap       map[string]string
}

// tree types the packages one go list names, every dependency from its
// source with no function bodies: what a store's names refer to is all the
// check needs of them. One go list for the whole tree, where go/build runs
// one for each package it imports.
type tree struct {
	fset  *token.FileSet
	pkgs  map[string]*listedPkg // by import path
	byDir map[string]*listedPkg
	done  map[string]*types.Package
}

// typeTree lists roots and every package they use, in the module at top,
// as built for goos without cgo, ready to type. With no go command it
// fails: the stores would go unchecked.
func typeTree(t *testing.T, top, goos string, roots ...string) *tree {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-deps", "-json=ImportPath,Dir,GoFiles,ImportMap"}, roots...)...)
	cmd.Dir = top
	cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0", "GOFLAGS=")
	b, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("go list for %s: %v: %s", goos, err, ee.Stderr)
		}
		t.Fatalf("no go command to list packages, so the stores go unchecked: %v", err)
	}
	tr := &tree{fset: token.NewFileSet(), pkgs: map[string]*listedPkg{}, byDir: map[string]*listedPkg{}, done: map[string]*types.Package{}}
	dec := json.NewDecoder(bytes.NewReader(b))
	for dec.More() {
		lp := &listedPkg{}
		if err := dec.Decode(lp); err != nil {
			t.Fatal(err)
		}
		tr.pkgs[lp.ImportPath], tr.byDir[lp.Dir] = lp, lp
	}
	for _, r := range roots {
		lp := tr.pkgs[r]
		if lp == nil {
			t.Fatalf("go list for %s names no %s", goos, r)
		}
	}
	return tr
}

func (tr *tree) Import(p string) (*types.Package, error) { return tr.ImportFrom(p, "", 0) }

func (tr *tree) ImportFrom(p, dir string, _ types.ImportMode) (*types.Package, error) {
	if p == "unsafe" {
		return types.Unsafe, nil
	}
	if from := tr.byDir[dir]; from != nil && from.ImportMap[p] != "" {
		p = from.ImportMap[p]
	}
	if pkg, ok := tr.done[p]; ok {
		return pkg, nil
	}
	lp := tr.pkgs[p]
	if lp == nil {
		return nil, errors.New("go list named no package " + p)
	}
	var files []*ast.File
	for _, name := range lp.GoFiles {
		f, err := parser.ParseFile(tr.fset, filepath.Join(lp.Dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	pkg, err := (&types.Config{Importer: tr, IgnoreFuncBodies: true}).Check(p, tr.fset, files, nil)
	if err != nil {
		return nil, err
	}
	tr.done[p] = pkg
	return pkg, nil
}

// storeCalls type-checks files as package pkg and answers each name in them
// that storeDenies, as "file function package.name", the file from top.
// A type error is an error: a store the check cannot type is not passed.
func storeCalls(fset *token.FileSet, imp types.Importer, pkg string, files []*ast.File, top string) ([]string, error) {
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}}
	if _, err := (&types.Config{Importer: imp}).Check(pkg, fset, files, info); err != nil {
		return nil, err
	}
	var out []string
	for _, f := range files {
		rel, err := filepath.Rel(top, fset.Position(f.Pos()).Filename)
		if err != nil {
			return nil, err
		}
		rel = filepath.ToSlash(rel)
		for _, d := range f.Decls {
			fn := "init"
			if fd, ok := d.(*ast.FuncDecl); ok {
				fn = funcName(fd)
			}
			ast.Inspect(d, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok {
					return true
				}
				o := info.Uses[id]
				if !storeDenies(o) {
					return true
				}
				name := o.Pkg().Name() + "." + o.Name()
				if fo, ok := o.(*types.Func); ok && fo.Signature().Recv() != nil {
					name = o.Pkg().Name() + "." + typeName(fo.Signature().Recv().Type()) + "." + o.Name()
				}
				out = append(out, rel+" "+fn+" "+name)
				return true
			})
		}
	}
	return out, nil
}

// The list of stores holds: each is a control package, its folder one
// name of the data folder, no two stores share a folder, and the command
// names each folder once, as the constant the list reads.
func TestStoresList(t *testing.T) {
	t.Parallel()
	dirs := map[string]bool{}
	for _, s := range stores {
		if !slices.Contains(controlPackages, s.pkg) {
			t.Errorf("store %s is not a control package", s.pkg)
		}
		if s.dir == "" || s.dir != path.Base(s.dir) || s.dir != filepath.Base(s.dir) || strings.HasPrefix(s.dir, ".") {
			t.Errorf("store %s: folder %q is not one name of the data folder", s.pkg, s.dir)
		}
		if dirs[s.dir] {
			t.Errorf("two stores own the folder %s", s.dir)
		}
		dirs[s.dir] = true
	}
	bp, err := gobuild.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]int{}
	for _, name := range bp.GoFiles {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if v, err := strconv.Unquote(lit.Value); err == nil && dirs[v] {
					named[v]++
				}
			}
			return true
		})
	}
	for d := range dirs {
		if named[d] != 1 {
			t.Errorf("the command names the store folder %q %d times, want once", d, named[d])
		}
	}
}

// The stores' check sees each way a store could touch a file by other than
// its handle, and passes what is a handle's or only looks like a call by
// path. Each fixture is a store's file, typed as the stores are.
func TestStoreCheckSeesEachWayAround(t *testing.T) {
	t.Parallel()
	tr := typeTree(t, root(t), runtime.GOOS, "os", "io/fs", "errors", "io/ioutil", "os/exec", "syscall", "path/filepath", "plugin",
		"golang.org/x/sys/unix")
	for _, c := range []struct {
		name, src string
		want      []string
	}{
		{"a call by path", `import "os"
func Open(dir string) ([]byte, error) { return os.ReadFile(dir) }`, []string{"Open os.ReadFile"}},
		{"an import renamed", `import o "os"
type S struct{}
func (s *S) save() error { return o.WriteFile("x", nil, 0o600) }`, []string{"S.save os.WriteFile"}},
		{"an import dotted", `import . "os"
func f() error { return Remove("x") }`, []string{"f os.Remove"}},
		{"a function kept as a value", `import "os"
var read = os.ReadFile
func f() { read("x") }`, []string{"init os.ReadFile"}},
		{"a function kept in a variable", `import "os"
func f() { rm := os.RemoveAll; rm("x") }`, []string{"f os.RemoveAll"}},
		{"in a closure and a generic", `import "os"
type S struct{}
func (s *S) f() { go func() { os.Remove("x") }() }
func g[T any]() { os.Lstat("x") }`, []string{"S.f os.Remove", "g os.Lstat"}},
		{"a second root by path", `import "os"
func f() { os.OpenRoot("/") }`, []string{"f os.OpenRoot"}},
		{"a file system by path", `import "os"
func f() { os.DirFS("/") }`, []string{"f os.DirFS"}},
		{"an os function touchCalls does not list", `import "os"
func f() { os.Chdir("/") }`, []string{"f os.Chdir"}},
		{"io/ioutil", `import "io/ioutil"
func f() { ioutil.ReadFile("x") }`, []string{"f ioutil.ReadFile"}},
		{"a walk", `import "path/filepath"
func f() { filepath.WalkDir(".", nil) }`, []string{"f filepath.WalkDir"}},
		{"a program by its type", `import "os/exec"
func f() { new(exec.Cmd).Run() }`, []string{"f exec.Cmd", "f exec.Cmd.Run"}},
		{"a method promoted from an embedded field", `import "os/exec"
type S struct{ *exec.Cmd }
func (s S) f() { s.Start() }`, []string{"init exec.Cmd", "S.f exec.Cmd.Start"}},
		{"syscall", `import "syscall"
func f() { syscall.Open("x", 0, 0) }`, []string{"f syscall.Open"}},
		{"x/sys/unix", `import "golang.org/x/sys/unix"
func f() { unix.Openat(0, "x", 0, 0) }`, []string{"f unix.Openat"}},
		{"a name that only looks like os", `type fake struct{}
func (fake) ReadFile(string) ([]byte, error) { return nil, nil }
func f() { os := fake{}; os.ReadFile("x") }`, nil},
		{"the handle", `import (
	"errors"
	"io/fs"
	"os"
)
func f(r *os.Root) error {
	if _, err := r.ReadFile("x"); errors.Is(err, fs.ErrNotExist) || os.IsNotExist(err) {
		return nil
	}
	w, err := r.OpenFile(".x", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	w.Close()
	return r.Rename(".x", "x")
}`, nil},
	} {
		f, err := parser.ParseFile(tr.fset, filepath.Join(string(filepath.Separator)+"fixture", "store.go"), "package fixture\n"+c.src, 0)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got, err := storeCalls(tr.fset, tr, "fixture", []*ast.File{f}, string(filepath.Separator)+"fixture")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var want []string
		for _, w := range c.want {
			want = append(want, "store.go "+w)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: the check saw %q, want %q", c.name, got, want)
		}
	}
}

// What the check saw is judged against controlAllowed: an entry lets its
// call pass in a store too, a store's call it lacks fails as a store's,
// and an entry no call needs fails, so the list only shrinks.
func TestTouchFailures(t *testing.T) {
	t.Parallel()
	store := "integration/store.go Open os.ReadFile"
	other := "api/x.go f os.Stat"
	if got := touchFailures([]string{store, store}, []string{store}); len(got) != 0 {
		t.Errorf("an allowed store call: %q", got)
	}
	if got := touchFailures([]string{store}, nil); len(got) != 1 || !strings.Contains(got[0], "a store touches a file by path") {
		t.Errorf("a store's call by path: %q", got)
	}
	if got := touchFailures([]string{other}, nil); len(got) != 1 || !strings.Contains(got[0], "a control package touches files") {
		t.Errorf("a control package's call: %q", got)
	}
	if got := touchFailures(nil, []string{store}); len(got) != 1 || !strings.Contains(got[0], "which no call needs any more") {
		t.Errorf("an entry no call needs: %q", got)
	}
}

// A store's file go list leaves out of every build the check types (import
// "C", a cgo or other build tag) fails the test, naming the file: a plain
// build may compile it, and its calls would go unchecked.
func TestStoreCheckReadsEveryFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":        "module fixture\n\ngo 1.24\n",
		"store.go":      "package fixture\n\nimport \"os\"\n\nfunc Open(r *os.Root) ([]byte, error) { return r.ReadFile(\"x\") }\n",
		"cgo.go":        "package fixture\n\nimport \"C\"\nimport \"os\"\n\nfunc a() { os.ReadFile(\"/etc/passwd\") }\n",
		"cgotag.go":     "//go:build cgo\n\npackage fixture\n\nimport \"os\"\n\nfunc b() { os.ReadFile(\"/etc/passwd\") }\n",
		"tag.go":        "//go:build sometag\n\npackage fixture\n\nimport \"os\"\n\nfunc c() { os.ReadFile(\"/etc/passwd\") }\n",
		"store_test.go": "package fixture\n",
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	calls, read := typeStores(t, dir, []string{"fixture"})
	if len(calls) != 0 {
		t.Errorf("the files read call %q, want none", calls)
	}
	var got []string
	for _, f := range unread(t, dir, read) {
		got = append(got, filepath.Base(f))
	}
	sort.Strings(got)
	if want := []string{"cgo.go", "cgotag.go", "tag.go"}; !slices.Equal(got, want) {
		t.Errorf("unread %q, want %q", got, want)
	}
}
