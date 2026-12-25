// Package run starts one turn of a stock agent CLI and watches it. It
// prepares the turn (its session, own replay or the vendor's resume, the
// person's permissions.toml, the guard's forbid list, the gateway path), stores
// run.started and turn.started, starts the agent as a child, and stores
// run.ended with the exit code and the vendor's own session id
// (resume_id) when it exits. All three carry the turn id. The child's base URL
// is <service>/s/<session>/t/<turn>, so the gateway gives every event of the
// child's model calls the same turn id.
//
// It knows nothing about jobs or queues: a runner calls it (package runner).
// A session's next turn continues by own replay for claude, codex and opencode (the
// gateway puts the earlier turn's history in front of its requests); with
// replay off, or for a session that has no history to replay and never used
// replay, it continues the vendor's conversation named by its resume_id
// (Continuity).
//
// The service log keeps the word run (run.start, run.exit): a run is the
// child process that does one turn.
package run

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/gateway"
	"github.com/staysup/agentbus/harness"
	"github.com/staysup/agentbus/homefiles"
	"github.com/staysup/agentbus/ids"
	"github.com/staysup/agentbus/logfile"
	"github.com/staysup/agentbus/proctag"
	"github.com/staysup/agentbus/redact"
	"github.com/staysup/agentbus/settings"
	"github.com/staysup/agentbus/store"
)

// MaxPrompt bounds a turn's prompt, in bytes.
const MaxPrompt = 256 << 10

// MaxFolder bounds a turn's folder, in bytes.
const MaxFolder = 4096

// ModelShape is the shape of a model name: it is only ever the value of
// --model. It takes OpenRouter's names too, such as
// deepseek/deepseek-v4.1-flash or a name with a :free variant. It never starts
// with a dash, so it is never read as a flag.
var ModelShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

// SessionShape is the shape of a session id, and of a turn id.
var SessionShape = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Launch is how a run reaches an agent binary: the binary's path, the child's
// inherited environment, explicit settings, and arguments before the run's own.
type Launch struct {
	Path string
	Env  []string
	// SetEnv holds settings supplied by the wire, added after filtering Env.
	SetEnv []string
	Args   []string
}

// Wire returns the Launch for agent, with baseURL reaching it through the
// child's environment or arguments, and acc saying how it reaches its model.
// It returns ErrNotFound or a *Refusal when it cannot.
type Wire func(agent, baseURL string, acc Access) (Launch, error)

// Access is how a turn's agent reaches its model. The zero value is the
// harness's own subscription.
type Access struct {
	// Kind is "" or "subscription", "openrouter" or "api".
	Kind string
	// KeyEnv, for openrouter, names the variable that holds the key. The
	// runner reads it when the turn starts; it is never stored.
	KeyEnv string
	// Model is the turn's model, for a wire that must name it in more than
	// --model.
	Model string
	// Placeholder, when set, is the credential the child gets instead of
	// one of this machine's: a runner holds no secrets, and control's
	// gateway swaps the real credential in on the way out. Nothing is read
	// from the runner's environment or sign-in.
	Placeholder string
}

// accessKnown says access is one a turn can run on: "" (the subscription),
// subscription, openrouter, api or a provider's name (harness.Providers).
func accessKnown(access string) bool {
	switch access {
	case "", harness.Subscription, harness.OpenRouter, harness.API, harness.None:
		return true
	}
	_, ok := harness.ProviderOf(access)
	return ok
}

// accessWords refuses an access that is none of accessKnown's.
const accessWords = "access must be subscription, openrouter, api or a provider (xai)"

// Refused makes a refusal a Wire can return: status and the person's words.
func Refused(status int, msg string) error { return refuse(status, msg) }

var (
	// ErrNotFound: the agent's binary is not on the service's PATH.
	ErrNotFound = errors.New("run: the agent's binary was not found")
)

// ReplayPlan is how a new claude or codex turn continues its session by own
// replay.
type ReplayPlan struct {
	// Turn is the earlier turn whose history is replayed: the session's
	// newest. Empty when the session cannot be continued by replay.
	Turn string
	// Failed, with Turn, says how that turn ended without finishing, as the
	// history's note tells the model. Empty when it finished.
	Failed string
	// FailedTurn, with Failed, names the turn that did not finish when it is
	// not Turn: the last model turn before Turn, when Turn and the turns
	// between ran no model.
	FailedTurn string
	// Refused, without Turn, says why the session cannot be continued by
	// replay, naming the turn.
	Refused string
	// Unusable, with Refused, says the newest turn's history can never be
	// rebuilt (replay.ErrUnusable), as after the service stopped during that
	// turn. Without it, the history may still be stored later.
	Unusable bool
	// Lost, with Refused, names the turn whose history cannot be rebuilt.
	Lost string
}

// Config is what the engine needs.
type Config struct {
	Store *store.Store
	// History is where a turn's start reads the session's earlier turns. Nil
	// reads Store.
	History History
	// BaseURL is the address a turn's agent reaches the service on, such as
	// http://127.0.0.1:8787. The agent runs on this machine, so it is a
	// loopback address whenever the service listens on one.
	BaseURL string
	// UserHome is the person's home folder on this machine: the ~ of the
	// policy's folders and where home_files are copied from. Empty is the
	// process's own (os.UserHomeDir).
	UserHome string
	// Wire says how a turn reaches each agent's binary. Nil refuses every
	// turn.
	Wire Wire
	// ReplayBase turns on own replay for a harness that names a replay format
	// (claude, codex, opencode): it plans how a new turn of agent's session
	// continues it (replay.Replayer.Base). Nil turns own replay off, and
	// those harnesses continue by the vendor's resume (Continuity).
	ReplayBase func(agent, session string) (ReplayPlan, error)
	// Settle, when set, is called after a turn's child exits and before its
	// run.ended is stored. It returns once the gateway has written every
	// model call of the turn (gateway.Settle). It reports false when that
	// could not be confirmed; run.ended then carries unsettled, and own
	// replay will not continue from that turn. Nil stores run.ended at
	// once.
	Settle func(session, turn string) bool
	// RunGrace is how long a stop waits after SIGTERM before SIGKILL. Zero
	// means 5 seconds.
	RunGrace time.Duration
	// DoneGrace is how long a run waits for its child to exit after its
	// harness wrote the end of its turn. Zero means DoneGrace.
	DoneGrace time.Duration
	// OutputGrace is how long a run waits for its child's output after the
	// child exits. Zero means OutputGrace.
	OutputGrace time.Duration
	// Settings hold the policy and the instructions every turn gets, read at
	// the start of every turn. Nil gives every turn the defaults.
	Settings settings.Store
	// Protect are files no turn may edit: the data folder's policy,
	// instructions, saved agents and tokens.
	Protect []string
	// Homes, when set, is the folder that holds a home of its own for each
	// session: <Homes>/<session>, made empty at the session's first turn,
	// kept for its next ones (the vendor's resume reads its transcript
	// there). The runner never removes one on its own: it can hold a
	// conversation the record cannot rebuild. A session started
	// before it was set has none, and keeps the service's own HOME. Each turn gets it as
	// HOME and as its harness's config folder (harness.Info.ConfigEnv). No
	// sign-in is put in it: set it only where the credential comes from
	// elsewhere, as on a runner that holds no secrets. Empty runs every turn
	// in the service's own HOME, with the harness's own sign-in.
	Homes string
	// HomesMade is where the runner records each home it makes in Homes,
	// one file per session, in a folder no Copy turn can read or write (the
	// data folder). A home in Homes without its record is never used
	// (ownHome). The record also lists the home_files the runner copied into
	// the home (grantsRecord), so nothing the runner reads or writes for a
	// home sits where a turn can write. Empty uses every home in Homes.
	HomesMade string
	// AgentHomes is the folder that holds each saved agent's own home on this
	// runner: <AgentHomes>/<agent id>, made at the agent's first turn here,
	// recorded in HomesMade (agentHomesRecord), and kept for every session of
	// the agent. The runner never removes one. Empty refuses every turn of an
	// agent with its own home (Request.AgentHome).
	AgentHomes string
	// Personal is agentbus up, the personal runner: an ordinary turn runs in
	// the person's real home (the service's own HOME), so their setup comes
	// along, and only a turn that needs a clean home — a whole-process wall, a
	// harness whose relay writes a home file, or a continuation of a session
	// that already has one — gets one from Homes. A compute runner (Personal
	// false) runs every turn in a clean per-session home.
	Personal bool
	// AgentName names a saved agent by its id in the transcript a turn on
	// another harness gets; "" or a nil func names it by harness and model.
	AgentName func(id string) string
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// MemoryKills is how many processes of the runner's cgroup the kernel's
	// memory killer has stopped so far, and whether that can be read (oom.go).
	// Nil reads memory.events (memoryKills); tests hand in counts.
	MemoryKills func() (int64, bool)
	// Wall builds the wall every Copy turn runs in (package wall, which the
	// command wires in: run imports nothing of it, so control never does).
	// Nil, or an error, refuses every Copy turn: it never runs without it.
	Wall func(w Wall, argv []string) (args []string, settings string, err error)
	// WallFolders are AgentBus's own folders a walled turn is kept out of:
	// own, the copies folder, which it reads only its own folders of (its
	// copy, temp, cache and home are there; wall.Spec.Own); data, AgentBus's
	// folders it neither reads nor writes: the runner's own state folder, and
	// on a laptop control's data folder (wall.Spec.Data). What it writes is an
	// allow-list (wall.Spec.Writable), so no list of the person's folders is
	// read: they are refused because they are on no list, wherever they are.
	WallFolders func() (own, data []string)
	// WallWritable is the allow-list of the wall w would be (wall.Spec.Writable),
	// read once when a walled turn's wall is built: the turn's hint names it
	// (wallhint.go). Nil, or an error, leaves the turn with no hint.
	WallWritable func(w Wall) ([]string, error)
	// WallRefused reads the writes the wall in dir (Wall.Dir) refused: once
	// the turn's command has ended, for the record, and while it runs, for
	// the turn's hint (wallhint.go). Each once, a name with a random part
	// counted once, and whether the wall marked them incomplete, so some may
	// be missing (wall.Refusals). Nil reads none.
	WallRefused func(dir string) (refused []WallRefusal, incomplete bool)
	// WallFiles is the folder each Copy turn's wall files (the launcher and
	// its settings) are made in: in the data folder, which WallFolders names, so
	// no turn's processes write another turn's wall before it starts (found
	// in review 2026-11-28: the shared temp folder let one turn rewrite the
	// next one's). New makes it. Empty: the system's temp folder (tests).
	WallFiles string
	// TreeDir is the folder each turn's process tree is saved in, and a
	// command's the runner runs (treefile.go): in the runner's state, which
	// every wall hides whole, so no turn writes a file that names another
	// process. New makes it. Empty saves none.
	TreeDir string
	// TurnTempRoot is the machine's short root of walled turns' private temp
	// folders (TurnTempRoot): a walled turn's TMPDIR is a new folder in this
	// runner's own folder in it, so a socket path there fits (turntemp.go).
	// New picks the runner's folder and removes what a crash left in it.
	// Empty: no walled turn starts.
	TurnTempRoot string
	// TurnTempOwner is the runner's data folder: its real path names the
	// runner's own folder in TurnTempRoot and is written in it, so a runner
	// clears only its own (TurnTempsFor).
	TurnTempOwner string
	// ToolsFiles is the folder a turn with no wall keeps its own files in:
	// its tool server files (harness.ToolsFiler) and its argument files
	// (harness.ArgFiler), newToolsFolder. In the runner's state, which every
	// wall hides whole, because the files hold the turn's token or its
	// stand-in. New makes it. Empty: such a turn does not start.
	ToolsFiles string
	// WallEnv is the environment a walled turn's command line starts with,
	// made from the turn's own (wall.Environ). Nil leaves it as it is.
	WallEnv func([]string) []string
	// WallPath are the machine's folders a walled turn's PATH holds just
	// ahead of /usr/bin (wall.MachinePath, wallPath): on macOS the developer
	// tools' programs, so no xcrun shim runs in the wall. Nil leaves PATH as
	// it is.
	WallPath []string
	// KeychainHas says whether a Keychain item is found with HOME at home
	// (KeychainHas, which the command wires in), for the start check of a
	// walled turn on its tool's own login (loginMissing). It reads only
	// whether the item exists. Nil checks nothing.
	KeychainHas func(home, item string) (found, known bool)
	// Logf writes one line to the service log: a child starting and exiting.
	// It is never given a token, a prompt or the child's output.
	Logf func(format string, args ...any)
	// RunLog keeps a child's output, once per exit: a header line and the
	// last RunOutputMax bytes of its stdout and stderr together. Nil discards
	// it. That output is the agent's own and may hold the person's data, so
	// it goes only here.
	RunLog func(session string, data []byte)
}

// Engine starts and stops turns. It is safe for concurrent use.
type Engine struct {
	cfg Config
	// toolsKey makes each session's own name for the tool server
	// (harness.ToolsNameFor): random, made at New, never shown.
	toolsKey  []byte
	runs      runs
	turnRules turnRules  // the live turns' forbid entries, for the gateway (slots.go)
	wallHints wallHints  // the live walled turns' hints, for their runner (wallhint.go)
	models    seenModels // what each harness's own models cache held (models.go)
	// agentHomes gives each agent's home one owner while it is made
	// (agenthome.go).
	agentHomes agentHomeLocks
	temps      turnTemps // the live walled turns' temp folders (turntemp.go)
}

// New returns the engine. It closes every turn's hold that the service's
// previous process left open: that process can no longer report their exit.
func New(cfg Config) (*Engine, error) {
	if cfg.History == nil && cfg.Store != nil {
		cfg.History = cfg.Store
	}
	if cfg.Store == nil {
		return nil, errors.New("run: no store")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MemoryKills == nil {
		cfg.MemoryKills = memoryKills
	}
	if cfg.RunGrace == 0 {
		cfg.RunGrace = 5 * time.Second
	}
	if cfg.DoneGrace == 0 {
		cfg.DoneGrace = DoneGrace
	}
	if cfg.OutputGrace == 0 {
		cfg.OutputGrace = OutputGrace
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	// The engine counts no turns: control counts each lane's places
	// (queue/lanes.go), and a runner starts every job it takes. A session
	// still runs one turn at a time (runs.take).
	// Made before any wall is built, so every wall denies them as it denies
	// the rest of the data folder.
	for _, d := range []string{cfg.WallFiles, cfg.ToolsFiles, cfg.TreeDir} {
		if d == "" {
			continue
		}
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	key, err := harness.NewToolsKey()
	if err != nil {
		return nil, err
	}
	e := &Engine{cfg: cfg, toolsKey: key}
	e.runs.grace, e.runs.logf = cfg.RunGrace, cfg.Logf
	// What a crash of this runner left in its own folder of turns' temp
	// folders. A root that cannot be used is logged here, and refuses each
	// walled turn (newTurnTemp); the runner's other turns still run.
	if cfg.TurnTempRoot != "" {
		if _, err := e.openTurnTemps(); err != nil {
			cfg.Logf("run.temp_root refused=%q", err.Error())
		} else {
			e.ClearIdleTemps(nil)
		}
	}
	if _, err := cfg.Store.CloseStaleHolds(cfg.Now().UTC(), newEventID); err != nil {
		return nil, err
	}
	return e, nil
}

// SetSettle sets Config.Settle, for a gateway made after the engine (it needs
// the engine's TurnSink). Call it before the first turn.
func (e *Engine) SetSettle(f func(session, turn string) bool) { e.cfg.Settle = f }

// Refusal is why a turn did not start. Status says what kind, in HTTP's
// words: 400 for the request or the service's own setup, 404 for a session no
// event names, 409 for a session that cannot take this turn now, 500 for a store that cannot be written, 503 while stopping.
// Nothing ran.
type Refusal struct {
	Status int
	Msg    string
}

func (r *Refusal) Error() string { return r.Msg }

func refuse(status int, msg string) *Refusal { return &Refusal{status, msg} }

// unusable is the refusal of a turn whose setting cannot be used, with the
// log line that says why. reason names the setting in the log.
func (e *Engine) unusable(agent, reason string, err error) *Refusal {
	var se *settings.Error
	if !errors.As(err, &se) {
		e.cfg.Logf("run.refused agent=%s reason=%s", agent, reason)
		return refuse(http.StatusInternalServerError, "the settings could not be read, so the turn did not start")
	}
	e.cfg.Logf("run.refused agent=%s reason=%s error=%q", agent, reason, se.Why)
	return refuse(http.StatusBadRequest, se.Where+" cannot be used, so the turn did not start: "+se.Why+". "+se.Fix+", and send the turn again.")
}

var storeFailed = refuse(http.StatusInternalServerError, "the store could not be read or written")

// readFailed is the refusal of a turn whose session's history could not be
// read: the History's own, when it says why in its words (a runner's read of
// control's record), else storeFailed.
func readFailed(err error) *Refusal {
	if r, ok := errors.AsType[*Refusal](err); ok {
		return r
	}
	return storeFailed
}

// History is where a turn's start reads the session's earlier turns: how the
// turn continues them (Continuation, UsedReplay) and their text
// (Transcript). The store is one; a runner's is control's record, read
// through the runner (runner.History), since its own store removes what
// control holds.
type History interface {
	Continuation(session string) (store.Continuation, error)
	UsedReplay(session string) (bool, error)
	Transcript(session string) ([]store.TranscriptTurn, error)
}

// Request is one turn to start.
type Request struct {
	// Session continues that session. Empty starts a new one, which needs
	// Harness and Folder.
	Session string
	// Made: AgentBus made Session (POST /api/v0/sessions), as control's
	// record says (queue.Spec.Made). The engine builds such a session's
	// context from its own record. One it did not make, first seen from a
	// terminal, continues only by its vendor's resume id (notMade).
	Made bool
	// NewSession is the id of a new session; empty picks one.
	NewSession string
	// Turn is the turn's id; empty picks one, t_ and 16 hex characters.
	Turn string
	// Harness is the program that runs the turn's loop, such as claude.
	Harness, Folder string
	// FolderRef is the reference of the person's folder a new session is
	// started in, for the record; "" when no connector owns it.
	FolderRef string
	// Workspace is the workspace the turn runs in (ws_...); stored on
	// turn.started so the record resolves a session's workspace, its head turn
	// and its changes by workspace, not by session id.
	Workspace      string
	Prompt, Model  string
	IdempotencyKey string // stored on turn.started, as the caller's key
	// Copy is Copy mode: the turn runs in the workspace's copy, and every
	// process of it in a Copy wall (Config.Wall). Stamped on the job from the
	// workspace record (the runner reads the workspace kind); the engine never
	// derives it.
	Copy bool
	// WallNoSockets is the shape of a Copy turn's wall: Unix sockets closed
	// (wall.Result.NoSockets). The runner takes it from the one reading of
	// its wall probe that allowed the turn, and the engine hands it to what
	// builds the wall (Wall.NoSockets); nothing reads the probe again.
	WallNoSockets bool
	// Sandbox, with Copy: the turn is a Sandbox workspace's (the job's wall
	// is the Sandbox one). It runs as a Copy turn does, in a wall of the
	// Sandbox level, and it keeps the person's permission rules, which a
	// Copy turn runs without.
	Sandbox bool
	// Cache is a Copy turn's own cache folder, in its workspace's state on
	// the runner (isolation.CacheDir), made at the turn's start if it is not
	// there. Its tools' cache variables point there (cacheEnv), so Close
	// removes what they kept. "" leaves them as they are.
	Cache string
	// Temp is a walled turn's workspace's folder of its sessions' own state
	// folders, in its state on the runner (isolation.TempDir): a harness
	// that keeps its state per session (harness.StateDir.Session) keeps it
	// in <Temp>/<session>.state, which Close removes. The turn's temp files
	// are not here: they go in a folder of the turn's own at a short path
	// (Config.TurnTemps, turntemp.go).
	Temp string
	// AgentID, Access and KeyEnv: the saved agent and how it reaches its
	// model (Access). Every turn needs Harness, a next one too (NoAgent):
	// with Session, the turn runs on that agent in the session's folder.
	AgentID        ids.AgentID
	Access, KeyEnv string
	// AgentModel is the named agent's model, for a next turn that names no
	// Model: the turn runs with it.
	AgentModel string
	// AgentName and AgentDescription are the turn's saved agent as control
	// held it when the turn started (jobs.AttemptStarted.Agent). The turn is
	// told its agent's name and description (agentText). An empty AgentName
	// tells it nothing.
	AgentName, AgentDescription string
	// Install is how to install Harness, in the words of the package the agent
	// was made from (jobs.TurnAgent.Install). Empty: the harness's own hint.
	Install string
	// AgentHome: the saved agent's home is its own (agents.HomeAgent): the
	// turn's harness reads and keeps its config in the agent's home on this
	// runner (Config.AgentHomes), in every mode and on every login, and
	// gets the tool's login from the local login (harness.Info.LocalLoginEnv,
	// LocalLoginLinks). False runs it as before, in the person's config.
	AgentHome bool
	// Origin, when set, is stored on turn.started: who started the turn
	// when the person did not.
	Origin *event.Origin
	// AskedApart: an asked turn runs in a workspace AgentBus made for the ask,
	// apart from its asker's (queue.Spec.Asked), so its folder holds the
	// asker's work as it was at the ask and its token does not reach the
	// asker's session.
	AskedApart bool
	// CopyOfWork: the turn's copy was made from another workspace's work
	// (isolation.Space.From), not from the person's folder. A turn told that
	// its copy is a new one (newCopyLine) is told which.
	CopyOfWork bool
	// Note, when set, gives the turn a note for its next main-thread model
	// call (a runner's attempt, runner.localNote), its first one too: who
	// asked for the turn, and that its copy is a new one, go that way, after
	// the history, for a harness own replay serves.
	Note func(text string)
	// Root and Depth place the turn in a request tree, for its token (Grant):
	// Root is the session the person's turn ran in, Depth how many agents
	// asked in a row before it. Empty Root means the turn's own session.
	Root  string
	Depth int
	// Token is the turn's own token when control minted it, for a runner of
	// a server: the child calls control's API at APIURL with it, and with
	// nothing else. The engine makes no token of its own: a turn with no
	// Token gets no AgentBus tools.
	Token, APIURL string
	// StandIn, when set, is the child's model credential in place of a
	// sign-in or key of this machine's: control minted it with Token
	// (jobs.AttemptStarted.StandIn), and control's gateway swaps it for the
	// real one. It is never Token: an agent sends its sign-in to its vendor
	// directly too, and the turn token opens control's API.
	StandIn string
	// OwnLogin says the turn runs on its tool's own login on this machine
	// (jobs.AttemptStarted's attempt.own_login): it runs in the real home of
	// the runner's user, on every runner, so the tool finds its login there,
	// and the wall hides none of the tool's own login files from it. The
	// data folder stays hidden. A turn on a key keeps today's home and wall.
	OwnLogin bool
	// HomeLogin says the turn, on its tool's own login, runs on the login in
	// its agent's own home (jobs.AttemptStarted's attempt.home_login):
	// control's decision, which the runner applies as it is and never makes
	// again (setUpAgentHome). False for every other turn.
	HomeLogin bool
	// Signin, when set, is why this turn's agent cannot reach its model now,
	// such as "Codex isn't logged in on build-box. Run `codex login` there,
	// or give this agent a key.": the turn is refused with it, after a
	// missing program and before anything is stored.
	Signin string
	// Settings, when set, are the settings this turn runs under, as control
	// took them when the turn's attempt started (jobs.AttemptStarted): its
	// commands and tools here, and its calls to control's API there, are all
	// decided by the same rules. RulesError, set instead, refuses the turn
	// with control's reason. Neither set: the engine reads its own settings
	// now, for a turn whose token it mints itself.
	Settings   *settings.RunnerSettings
	RulesError *settings.Error
	// AllowOnce are command lines a person allowed once on an earlier card,
	// for this continuation turn only (api/approvals.go, decision "once").
	// The gateway lets exactly these run; nothing is written to the settings.
	AllowOnce []string
	// Recorded, when set, is called once the turn's start is in this engine's
	// record (turn.started, context.added) and before its child starts. A
	// runner of a server sends that record to control in it and returns only
	// once control holds it: what control decides by the turn's start, such as
	// whether a command of it may run (turn.started's commands_run), it reads
	// from its own record before the child can ask. An error refuses the turn.
	Recorded func(session string) error
}

// startNotRecorded refuses a turn whose start control's record could not take.
const startNotRecorded = "the turn's start could not be sent to control's record, so the turn did not start"

// Turn is a turn that started.
type Turn struct {
	Session, ID string
	// BaseURL is the address the agent uses, <service>/s/<session>/t/<turn>.
	BaseURL string
	temp    string // a walled turn's own temp folder, for tests
	done    chan struct{}
	end     Ended
}

// Ended is how a turn's child ended.
type Ended struct {
	ExitCode  int
	Stopped   bool // a stop came while it ran
	Unsettled bool // the gateway's writes could not be confirmed
	// Output and OutputBytes, for a harness with no model (Info.NoModel):
	// the end of what it wrote to stdout and stderr together, at most
	// NoModelOutput bytes, and all the bytes it wrote. Its result.
	Output      string
	OutputBytes int64
}

// NoModelOutput bounds the end of a no-model turn's output its result keeps,
// as a command's was (16 KiB).
const NoModelOutput = 16 << 10

// Done is closed once the turn's run.ended is stored.
func (t *Turn) Done() <-chan struct{} { return t.done }

// Ended is how the turn ended. Read it after Done.
func (t *Turn) Ended() Ended { <-t.done; return t.end }

// missingAgent is the fixed reply when agent's program is not on the service's
// PATH. The program has the agent's name. install is how to install it, or ""
// for the harness's own hint.
func missingAgent(agent, install string) string {
	cannot := "agent " + agent + " cannot start: the program " + agent + " is not on the service's PATH. "
	if install != "" {
		return cannot + install
	}
	product := ""
	if h, ok := harness.Get(agent); ok {
		product = h.Info().InstallHint()
	}
	return cannot + "Install " + product + " and run " + agent + " once to sign in, then try again. " +
		"If it is installed, start agentbus from a shell where " + agent + " runs."
}

// KnownHarness says a turn can start on name.
func KnownHarness(name string) bool {
	_, ok := harness.Get(name)
	return ok
}

// unknownHarness refuses a turn on a harness no turn can start.
func unknownHarness() string { return "agent must be " + harness.NameList() }

// CheckPrompt says what is wrong with a prompt and a model, or "".
func CheckPrompt(prompt, model string) string {
	if !PromptOK(prompt) {
		return "prompt must be from 1 byte to 256 KiB, with no NUL byte"
	}
	if model != "" && !ModelShape.MatchString(model) {
		return "model must match " + ModelShape.String()
	}
	return ""
}

// PromptOK says a prompt is from 1 byte to MaxPrompt, with no NUL byte.
func PromptOK(prompt string) bool {
	return prompt != "" && len(prompt) <= MaxPrompt && strings.IndexByte(prompt, 0) < 0
}

// Start starts a turn: a new session's first, or req.Session's next. It
// returns once the turn's run.started and turn.started are stored and its
// child has started, or a *Refusal saying why nothing ran.
func (e *Engine) Start(req Request) (*Turn, error) {
	if msg := CheckPrompt(req.Prompt, req.Model); msg != "" {
		return nil, refuse(http.StatusBadRequest, msg)
	}
	if req.Turn == "" {
		req.Turn = "t_" + randomHex(8)
	} else if !SessionShape.MatchString(req.Turn) {
		return nil, refuse(http.StatusBadRequest, "turn must match "+SessionShape.String())
	}
	if req.Session != "" {
		return e.next(req)
	}
	if !KnownHarness(req.Harness) {
		return nil, refuse(http.StatusBadRequest, unknownHarness())
	}
	if len(req.Folder) > MaxFolder || !filepath.IsAbs(req.Folder) || !isDir(req.Folder) {
		return nil, refuse(http.StatusBadRequest, "folder must be an absolute path to an existing directory, at most 4096 bytes")
	}
	id := req.NewSession
	if id == "" {
		id = randomHex(8)
	} else if !SessionShape.MatchString(id) {
		return nil, refuse(http.StatusBadRequest, "session must match "+SessionShape.String())
	}
	// Before the slot is taken: a refusal here holds nothing.
	if !accessKnown(req.Access) {
		return nil, refuse(http.StatusBadRequest, accessWords)
	}
	if code, msg := e.runs.take(id); code != 0 {
		return nil, refuse(code, msg)
	}
	// With no model of its own, the turn takes the agent's (the same fallback
	// next applies to a continuation turn).
	model := req.Model
	if model == "" {
		model = req.AgentModel
	}
	// A session whose turns so far ran no model (a "!" line before any
	// agent's turn) has not run, so this turn is its first. It is still shown
	// those turns, as text in front of its prompt, as every model turn of a
	// session is shown its earlier turns.
	// When they ran in a copy removed since, it is told so, as next does.
	continuity, context, newCopy := "", "", ""
	if h, ok := harness.Get(req.Harness); ok && !h.Info().NoModel {
		c, err := e.cfg.History.Continuation(id)
		if err == nil {
			newCopy = newCopyOf(req, c)
			continuity, context, err = e.asText(id, len(req.Prompt), transcriptRanHead, false, newCopy)
		}
		if err != nil {
			e.runs.release(nil, id)
			return nil, readFailed(err)
		}
		if continuity == ByTranscript {
			newCopy = "" // the text says it
		}
	}
	return e.start(turn{harness: req.Harness, folder: req.Folder, continuity: continuity, context: context, newCopy: newCopy, folderRef: req.FolderRef, workspace: req.Workspace, copy: req.Copy, wallNoSockets: req.WallNoSockets, sandbox: req.Copy && req.Sandbox, cache: req.Cache, temp: req.Temp, session: id, id: req.Turn,
		model: model, prompt: req.Prompt, key: req.IdempotencyKey,
		agentID: req.AgentID, agentName: req.AgentName, agentDescription: req.AgentDescription, install: req.Install, agentHome: req.AgentHome, access: req.Access, keyEnv: req.KeyEnv, origin: req.Origin, askedApart: req.AskedApart, note: req.Note, root: req.Root, depth: req.Depth,
		token: req.Token, apiURL: req.APIURL, standIn: req.StandIn, ownLogin: req.OwnLogin, homeLogin: req.HomeLogin, signin: req.Signin, allowOnce: req.AllowOnce, recorded: req.Recorded,
		settings: req.Settings, rulesErr: req.RulesError})
}

// next starts the next turn of req.Session, in its own agent and folder.
func (e *Engine) next(req Request) (*Turn, error) {
	session := req.Session
	if !SessionShape.MatchString(session) {
		return nil, refuse(http.StatusBadRequest, "session must match "+SessionShape.String())
	}
	c, err := e.cfg.History.Continuation(session)
	if err != nil {
		return nil, readFailed(err)
	}
	if !c.Known {
		return nil, refuse(http.StatusNotFound, "no such session")
	}
	// The slot and the session are taken before the session is read again,
	// so a turn that started meanwhile is either refused here as busy or
	// already shows its open run.started below.
	if code, msg := e.runs.take(session); code != 0 {
		return nil, refuse(code, msg)
	}
	fail := func(r *Refusal) (*Turn, error) {
		e.runs.release(nil, session)
		return nil, r
	}
	if c, err = e.cfg.History.Continuation(session); err != nil {
		return fail(readFailed(err))
	}
	if c.Open {
		return fail(refuse(http.StatusConflict, TurnRunning))
	}
	if !KnownHarness(c.Harness) {
		return fail(refuse(http.StatusConflict, "this session cannot be continued from here"))
	}
	// The turn runs on the agent it names, as control read it once when the
	// turn was asked for: the same answer control's relay adds the
	// credential for. A session keeps no agent of its own, only its folder;
	// the record keeps which agent and model each past turn ran with, as
	// history. With no model of its own, the turn takes the agent's.
	if req.Harness == "" {
		return fail(refuse(http.StatusBadRequest, NoAgent))
	}
	if !KnownHarness(req.Harness) {
		return fail(refuse(http.StatusBadRequest, unknownHarness()))
	}
	if !accessKnown(req.Access) {
		return fail(refuse(http.StatusBadRequest, accessWords))
	}
	agent, agentID, access, keyEnv, model := req.Harness, req.AgentID, req.Access, req.KeyEnv, req.Model
	if model == "" {
		model = req.AgentModel
	}
	// How the turn reaches the session's earlier turns depends on the agent
	// (Continuity): by own replay, the child starts fresh and the gateway
	// puts the earlier turn's history in front of its requests; by resume,
	// the vendor's own resume_id. A turn on another harness than the latest
	// turn's cannot read that turn's history, which is in the other vendor's
	// format, nor can a turn of codex on OpenRouter give or take one
	// (replayLayout): it starts fresh with the earlier turns as plain text.
	var from, recovered, recoveredWhy, context string
	// lost says the newest turn's history can never be rebuilt, so a
	// transcript says that instead of naming a switch of agent.
	lost := false
	// lostTurn and lostWhy name that turn and why, for the turn's record
	// (history.missing) and its own context (lostHead).
	var lostTurn, lostWhy string
	said := false // the turn's context says it, so its record does too
	newCopy := newCopyOf(req, c)
	continuity := e.Continuity(agent)
	if h, ok := harness.Get(agent); ok && h.Info().NoModel {
		// A turn with no model runs its own line and reads no conversation
		// (ByNone).
		continuity = ByNone
	} else if !req.Made && c.ResumeID == "" {
		// A session AgentBus did not make, first seen from a terminal,
		// holds its conversation in the vendor's resume id alone: with
		// none, the turn would start with no history and nothing would say
		// so. It ends failed with the reason instead, whoever sent it (the
		// person, or a delivered result). This is the one place that
		// decides it (store.Session.Resumable shows the same rule).
		return fail(refuse(http.StatusConflict, notMade))
	} else if agent != c.Harness || (continuity == ByReplay && !(replayLayout(agent, access) && replayLayout(c.Harness, c.Access))) {
		if continuity, context, err = e.asText(session, len(req.Prompt), transcriptHead, false, newCopy); err != nil {
			return fail(readFailed(err))
		}
	}
	if continuity == ByReplay {
		plan, err := e.cfg.ReplayBase(c.Harness, session)
		if err != nil {
			return fail(readFailed(err))
		}
		if plan.Turn != "" {
			from = plan.Turn
			if plan.Failed != "" {
				// A model turn did not finish (the newest, or the last before
				// turns that ran no model). The turn continues after it
				// anyway, and its history says how.
				recovered, recoveredWhy = plan.Turn, plan.Failed
				if plan.FailedTurn != "" {
					recovered = plan.FailedTurn
				}
			}
		} else {
			// The newest turn's history cannot be rebuilt. A session that
			// never used replay, such as one from before replies were
			// stored, still continues by the vendor's resume: its resume_id
			// names the whole conversation. A session that did use replay
			// does not: its resume_id names only its last turn's own process.
			// It gets the earlier turns as text instead when that turn's
			// history can never be rebuilt.
			lost = plan.Unusable
			if lost {
				lostTurn, lostWhy = plan.Lost, plan.Refused
			}
			used, err := e.cfg.History.UsedReplay(session)
			if err != nil {
				return fail(readFailed(err))
			}
			switch {
			case !used && c.ResumeID != "":
				continuity = ByResume
			case plan.Unusable:
				// No history will ever be rebuilt for that turn, so waiting
				// cannot help: the turn gets the earlier turns as text, as on
				// a switch of agent, and the session goes on.
				if continuity, context, err = e.asText(session, len(req.Prompt), lostHead(lostTurn, lostWhy), true, newCopy); err != nil {
					return fail(readFailed(err))
				}
				said = true
			default:
				return fail(refuse(http.StatusConflict, "this session cannot be continued from here: "+plan.Refused))
			}
		}
	}
	// A vendor's resume_id names the conversation of the turn that gave it.
	// One from before a switch to another harness (the turns since left
	// none) lacks the turns since, and may be the other vendor's: the turn
	// gets the earlier turns as text instead.
	// Nor does it hold a turn that ran no model since (RanSinceResume): the
	// turn gets the earlier turns as text too, where that one is shown.
	if continuity == ByResume && c.ResumeID != "" && (c.ResumeStale || c.RanSinceResume) {
		head := transcriptHead
		switch {
		case lost:
			head, said = lostHead(lostTurn, lostWhy), true
		case !c.ResumeStale:
			head = transcriptRanHead
		}
		if continuity, context, err = e.asText(session, len(req.Prompt), head, lost, newCopy); err != nil {
			return fail(readFailed(err))
		}
	}
	// A turn on its tool's own login runs in the real home (Request.OwnLogin),
	// a key turn in the session's clean home. The vendor keeps a resume in
	// the home its turn ran in, so a turn whose home may differ from its last
	// turn's gets the earlier turns as text instead (design decided 15;
	// resumeElsewhere).
	// A harness that runs in the session's home in a wall
	// (harness.Info.WallHome) runs there on every walled turn, whatever its
	// login, so its resume is there when its last run was there too
	// (run.started's session_home). A turn moving into that home or out of
	// it, as a session from before it did (found in review 2026-12-07,
	// t_f7c527f2da15b3d4) or one moved between Direct and Copy, gets the
	// earlier turns as text.
	// ranHead opens the earlier turns as text from here on: naming the turn
	// whose history is lost, when one is (CodeRabbit, 2026-12-14: a home
	// change after a lost history dropped the notice).
	ranHead := func() string {
		if lost {
			said = true
			return lostHead(lostTurn, lostWhy)
		}
		return transcriptRanHead
	}
	// A turn in its agent's own home resumes only a conversation that ran in
	// that same home: its vendor keeps it in the agent's config folder. One
	// moving into an agent's home, out of one, or into another agent's gets
	// the earlier turns as text.
	nowAgentHome := ids.AgentID("")
	if req.AgentHome {
		nowAgentHome = agentID
	}
	nowSessionHome := req.Copy && wallHome(agent) && !req.AgentHome
	// A turn on a borrowed login runs in a new login folder of its own
	// (borrowsLogin), where no vendor resume is: it always gets the earlier
	// turns as text.
	borrowing := false
	if hh, ok := harness.Get(agent); ok {
		borrowing = borrowsLogin(hh.Info(), req.AgentHome, req.OwnLogin, req.HomeLogin)
	}
	if continuity == ByResume && c.ResumeID != "" && borrowing {
		if continuity, context, err = e.asText(session, len(req.Prompt), ranHead(), lost, newCopy); err != nil {
			return fail(readFailed(err))
		}
	} else if continuity == ByResume && c.ResumeID != "" && (nowAgentHome != "" || c.ResumeAgentHome != "") {
		if nowAgentHome != c.ResumeAgentHome {
			if continuity, context, err = e.asText(session, len(req.Prompt), ranHead(), lost, newCopy); err != nil {
				return fail(readFailed(err))
			}
		}
	} else if continuity == ByResume && c.ResumeID != "" && (nowSessionHome || c.ResumeSessionHome) {
		if nowSessionHome != c.ResumeSessionHome {
			if continuity, context, err = e.asText(session, len(req.Prompt), ranHead(), lost, newCopy); err != nil {
				return fail(readFailed(err))
			}
		}
	} else if continuity == ByResume && c.ResumeID != "" && e.cfg.Homes != "" {
		if _, clean := e.ownHome(session); resumeElsewhere(clean, e.cfg.Personal, req.OwnLogin, c.ResumeOwnLogin) {
			if continuity, context, err = e.asText(session, len(req.Prompt), ranHead(), lost, newCopy); err != nil {
				return fail(readFailed(err))
			}
		}
	}
	// The vendor's resume carries the conversation only with a resume_id,
	// and only for a session that never used own replay: after it, as after
	// a restart with -replay=false, the resume_id names only the last
	// turn's own fresh process. When it cannot carry on, the turn gets the
	// earlier turns as text: AgentBus builds a turn's context from its own
	// record. Only a session AgentBus made gets here with no resume_id
	// (notMade, above); one seen only through the gateway names no agent
	// and is refused above too.
	if continuity == ByResume {
		used := false
		if c.ResumeID != "" {
			if used, err = e.cfg.History.UsedReplay(session); err != nil {
				return fail(readFailed(err))
			}
		}
		if c.ResumeID == "" || used {
			if continuity, context, err = e.asText(session, len(req.Prompt), ranHead(), lost, newCopy); err != nil {
				return fail(readFailed(err))
			}
		}
	}
	// The session decides its folder. One sent that differs is refused,
	// never quietly replaced.
	if req.Folder != "" && filepath.Clean(req.Folder) != filepath.Clean(c.Folder) {
		return fail(refuse(http.StatusBadRequest, "folder is not this session's folder "+strconv.Quote(c.Folder)+
			"; leave folder out to use the session's"))
	}
	t := turn{next: true, harness: agent, folder: c.Folder, folderRef: c.FolderRef, workspace: req.Workspace, copy: req.Copy, wallNoSockets: req.WallNoSockets, sandbox: req.Copy && req.Sandbox, cache: req.Cache, temp: req.Temp, session: session, id: req.Turn, resumeID: c.ResumeID, replayFrom: from,
		recoveredFrom: recovered, recoveredWhy: recoveredWhy, continuity: continuity, model: model,
		prompt: req.Prompt, context: context, key: req.IdempotencyKey,
		agentID: agentID, agentName: req.AgentName, agentDescription: req.AgentDescription, install: req.Install, agentHome: req.AgentHome, access: access, keyEnv: keyEnv, origin: req.Origin, askedApart: req.AskedApart, note: req.Note, root: req.Root, depth: req.Depth,
		token: req.Token, apiURL: req.APIURL, standIn: req.StandIn, ownLogin: req.OwnLogin, homeLogin: req.HomeLogin, signin: req.Signin, allowOnce: req.AllowOnce, recorded: req.Recorded,
		settings: req.Settings, rulesErr: req.RulesError}
	// The earlier turns as text say it themselves (headNow), and a turn
	// with no model has no one to tell.
	if continuity != ByTranscript && continuity != ByNone {
		t.newCopy = newCopy
	}
	if said && continuity == ByTranscript {
		t.missing, t.missingWhy = lostTurn, lostWhy
	}
	if continuity != ByResume {
		// A fresh child: the history comes from the gateway (replay), or
		// from the transcript in its prompt, or it has none.
		t.resumeID = ""
	}
	return e.start(t)
}

// asText is how a next turn reaches the earlier turns when neither own
// replay nor the vendor's resume can: as text before its prompt, under head.
// Its continuity is ByTranscript only when there is text to give; with none
// it is "", as on a first turn, so the record never says transcript for a
// turn that was shown nothing.
// A turn whose history is lost (lost) is always told so, under head, even
// when no earlier turn fits beside its prompt; with no room for that
// either, it does not start (Codex review, 2026-12-14: a prompt near
// MaxPrompt dropped both the notice and history.missing).
// newCopy, when set, is told in head, in place of where the files are
// (headNow).
func (e *Engine) asText(session string, promptLen int, head string, lost bool, newCopy string) (continuity, context string, err error) {
	turns, err := e.cfg.History.Transcript(session)
	if err != nil {
		return "", "", err
	}
	head = headNow(head, newCopy, turns)
	context = e.transcript(turns, promptLen, head)
	if context == "" && lost {
		context = head + transcriptNoneFit + transcriptFoot
		if promptLen+len(context) > MaxPrompt {
			return "", "", refuse(http.StatusRequestEntityTooLarge, "this turn did not get the whole history of its session, "+
				"and the prompt leaves no room to say so: send a shorter prompt")
		}
	}
	if context == "" {
		return "", "", nil
	}
	return ByTranscript, context, nil
}

// How a session's next turn reaches its earlier turns.
const (
	// ByReplay: the child starts fresh, with no vendor resume, and the
	// gateway puts the earlier turn's whole history in front of each of its
	// model requests (package replay). The turn's turn.started names that
	// turn in replay_from.
	ByReplay = "replay"
	// ByResume: the vendor's own resume, from the session's resume_id.
	ByResume = "resume"
	// ByTranscript: the turn runs on another harness than the session's
	// latest turn, that turn's history can never be rebuilt for replay, the
	// vendor's resume would miss a turn that ran no model (RanSinceResume)
	// or cannot carry on at all (no resume_id, or the session used own
	// replay), or it is an agent's first turn after turns that ran no model.
	// The child starts fresh, and its prompt is the earlier turns as plain
	// text (transcript.go), then the person's words. The turn's turn.started
	// keeps that text in context. Only a turn that got some text says so
	// (asText); with none to give, its continuity is "".
	ByTranscript = "transcript"
	// ByNone: the turn has no model (harness.Info.NoModel), such as a shell
	// turn. It runs its own line and gets no earlier turn. It is still one of
	// the session's turns: the next model turn sees what it ran
	// (store.RanText), in its replayed history, or as text before its prompt
	// when it is the agent's first turn or would resume. The
	// session's agent stays the one its model turns ran on (the store's
	// Continuation passes over it). Its turn.started and run.started both say
	// so, so the record alone tells it apart.
	ByNone = "none"
)

// Continuity says how agent's next turns continue a session. A harness with a
// replay format (harness.Info.Replay) uses own replay when ReplayBase is set:
// claude, codex and opencode send the whole conversation on every request, so
// the gateway can rebuild what the vendor's resume would send. Any other agent,
// and every agent with ReplayBase nil, use the vendor's resume.
func (e *Engine) Continuity(agent string) string {
	if h, ok := harness.Get(agent); ok && h.Info().Replay != "" && e.cfg.ReplayBase != nil {
		return ByReplay
	}
	return ByResume
}

// replayLayout says own replay knows the requests agent sends with access:
// on a subscription always, on OpenRouter only when the harness says so
// (harness.Info.ReplayOnOpenRouter). A turn of a harness that does not
// neither gives nor takes a replayed history: a turn after one, or on one,
// gets the transcript.
func replayLayout(agent, access string) bool {
	if h, ok := harness.Get(agent); ok && h.Info().ReplayOnOpenRouter {
		return true
	}
	return access != harness.OpenRouter
}

// TurnRunning is the refusal of a turn sent to a session whose turn runs.
const TurnRunning = "a turn is already running in this session"

// notMade is the reason a turn of a session AgentBus did not make (first seen
// from a terminal) ends failed when its agent gave it no resume id: nothing
// can carry its conversation on.
const notMade = "this session cannot be continued from here: it was started from a terminal, not by AgentBus, " +
	"and its agent gave it no resume id, so the turn would start with no history. Start a new session to go on"

// turn is one start of an agent: a new session's first, or a session's next.
type turn struct {
	settings                 *settings.RunnerSettings // the rules control took for the turn (Request.Settings)
	rulesErr                 *settings.Error          // or why it has none
	harness, folder, session string
	workspace                string // the workspace the turn runs in; stored on turn.started
	copy                     bool   // the folder is a copy, every process walled (Config.Wall): Copy mode, or Sandbox
	wallNoSockets            bool   // its wall closes Unix sockets (Request.WallNoSockets)
	sandbox                  bool   // with copy, Sandbox mode: the person's permission rules apply
	cache                    string // Copy mode: the session's own cache folder (Request.Cache)
	temp                     string // Copy mode: the workspace's folder of session state folders (Request.Temp)
	folderRef                string // the person's folder, by its reference
	id                       string // the turn id
	resumeID                 string // a next turn by resume: the conversation it continues; empty for a first
	replayFrom               string // a next turn by replay: the earlier turn whose history the gateway replays
	recoveredFrom            string // a next turn by replay after a turn that did not finish: that turn
	recoveredWhy             string // and how it ended
	continuity               string // a next turn: ByReplay or ByResume; empty for a first
	model                    string
	prompt                   string
	context                  string      // put before prompt: the earlier turns as text (ByTranscript)
	key                      string      // the caller's idempotency key, or ""
	agentID                  ids.AgentID // the saved agent
	agentName                string      // its name (Request.AgentName)
	agentDescription         string      // its description (Request.AgentDescription)
	install                  string      // how to install its harness (Request.Install)
	agentHome                bool        // its harness runs in the agent's own home (Request.AgentHome)
	access                   string      // how it reaches its model
	keyEnv                   string      // for openrouter: the name of the key's variable
	origin                   *event.Origin
	askedApart               bool
	newCopy                  string            // what the turn is told of its new or reset copy (newCopyOf), or ""
	note                     func(text string) // Request.Note
	missing, missingWhy      string            // the earlier turn whose history it lacks, and why (history.missing)
	root                     string            // the request tree's root session; "" for this one
	depth                    int
	token, apiURL            string                     // control's token for the turn and its API (Request.Token)
	standIn                  string                     // the child's model credential (Request.StandIn); "" for its own
	ownLogin                 bool                       // the turn runs on its tool's own login (Request.OwnLogin)
	homeLogin                bool                       // on the login in its agent's own home (Request.HomeLogin)
	signin                   string                     // why control has no credential for the agent now
	allowOnce                []string                   // command lines allowed once for this turn, from an earlier card
	recorded                 func(session string) error // Request.Recorded

	// next: the turn continues a session that has run (Engine.next), as
	// against a session's first turn. Its continuity does not say which: a
	// next turn with nothing to show from earlier turns has none, as a
	// first turn has.
	next bool
}

// start stores run.started and turn.started, starts t's child in a slot
// already taken for t.session, and stores run.ended when it exits. A
// failed run.started write starts nothing: the store is the only record of
// the child, and of its agent and folder for TurnSink. A child that cannot
// start after run.started is stored, or whose turn.started cannot be
// stored, gets its run.ended with the reason. The slot is freed when
// nothing started, or once the child's run.ended is stored.
func (e *Engine) start(t turn) (*Turn, error) {
	h, _ := harness.Get(t.harness) // Start and next checked it (KnownHarness)
	if h.Info().NoModel {
		// A first turn too: the record says it ran no model, so the
		// session's agent is never read from it.
		t.continuity = ByNone
	}
	// run.started names the continuity only for ByNone: the store's
	// Continuation reads the session's agent from it too, and must pass over
	// a turn with no model there as well.
	runContinuity := ""
	if t.continuity == ByNone {
		runContinuity = ByNone
	}
	started := false
	defer func() {
		if !started {
			e.turnRules.clear(t.session, t.id)
			e.wallHints.clear(t.session, t.id)
			e.runs.release(nil, t.session)
		}
	}()
	// The person's settings, read for every turn at one moment, before
	// anything is stored: the policy, the instructions and the settings
	// version the turn records. A policy that cannot be used stops the
	// turn: it never runs without it. Instructions that cannot be used stop
	// it too.
	snap, err := e.settingsFor(t)
	if err != nil {
		reason := "permissions_file"
		var se *settings.Error
		if errors.As(err, &se) && se.Setting == "instructions" {
			reason = "instructions_file"
		}
		return nil, e.unusable(t.harness, reason, err)
	}
	// Only a Sandbox turn runs under the person's allow and ask lists: they
	// are what Sandbox adds. Every other turn (Copy, Direct) runs under
	// settings.NoRules, every command and tool allowed and the forbid list
	// kept: control pinned them for a job's turn, and a turn
	// this service starts takes them here. They are kept under their own
	// version, which the turn's token names, so the gateway and control's
	// tool gate decide by the same rules.
	if !t.sandbox {
		snap.Policy, snap.PolicyVersion = settings.NoRules(snap.Policy)
	}
	perm := snap.Policy
	// Its saved agent's name and description head the instructions, so
	// they reach the agent wherever the instructions do.
	hint := joinText(agentText(t.agentName, t.agentDescription), e.fillInstructions(snap.Instructions, t.session))
	baseURL := e.cfg.BaseURL + "/s/" + t.session + "/t/" + t.id
	if e.cfg.Wire == nil {
		return nil, refuse(http.StatusNotFound, "this service starts no turns")
	}
	acc := Access{Kind: t.access, KeyEnv: t.keyEnv, Model: t.model}
	acc.Placeholder = t.standIn
	l, err := e.cfg.Wire(t.harness, baseURL, acc)
	var refusal *Refusal
	switch {
	case errors.As(err, &refusal):
		e.cfg.Logf("run.refused agent=%s access=%s reason=wire", t.harness, t.access)
		return nil, refusal
	case errors.Is(err, ErrNotFound):
		// 400: the service's own setup, which the person fixes, and nothing
		// is stored. The reply never quotes PATH: it names the person's home
		// folder and tools.
		e.cfg.Logf("run.refused agent=%s program=%s reason=not_on_path", t.harness, t.harness)
		return nil, refuse(http.StatusBadRequest, missingAgent(t.harness, t.install))
	case err != nil:
		return nil, refuse(http.StatusInternalServerError, "the agent could not be started")
	}
	if t.signin != "" {
		e.cfg.Logf("run.refused agent=%s access=%s reason=signin", t.harness, t.access)
		return nil, refuse(http.StatusBadRequest, t.signin)
	}
	// The turn's own token is control's, made for this attempt of the turn's
	// job (jobs/tokens.go; api/tokens.go says what it may do), and ends with
	// it. It goes into the child's environment only, beside control's
	// address; an API key never does. The engine makes no token of its
	// own (the abt_ kind retired in 0.6.15): a turn handed none has no
	// AgentBus tools.
	apiURL, childTok := t.apiURL, t.token
	cmd := exec.Command(l.Path)
	asked := askedBy(t.origin)
	cmd.Env = turnEnv(l.Env, os.Environ())
	noModel := h.Info().NoModel
	if noModel {
		// A harness with no model runs a command line someone else wrote: it
		// gets the runner's environment without AgentBus's own variables, so
		// no turn token, as a command AgentBus ran always did.
		parent := l.Env
		if parent == nil {
			parent = os.Environ()
		}
		cmd.Env = commandEnv(parent, t.folder)
	}
	cmd.Env = setEnv(cmd.Env, l.SetEnv)
	// Every agent's CLI gets the turn's key in its environment, whatever the
	// CLI: one rule (harness.ToolsKeyEnv). Its tool server client reads it
	// there. Beside it, control's address (harness.URLEnv), as this runner
	// reaches control: a path the API hands the turn, such as an
	// integration's remote, is joined to it.
	if !noModel && childTok != "" {
		cmd.Env = setEnv(cmd.Env, []string{harness.ToolsKeyEnv + "=" + childTok})
		if u := TurnURL(apiURL); u != "" {
			cmd.Env = setEnv(cmd.Env, []string{harness.URLEnv + "=" + u})
		}
	}
	// The host's own environment, before e.home swaps in a clean session home:
	// Copy mode hides the CLI's real login file, which sits under the host HOME,
	// not the empty session home (its login file does not exist).
	hostEnv := append([]string(nil), cmd.Env...)
	// Personal (agentbus up): an ordinary turn runs in the person's real home,
	// so their setup comes along. A clean home is still used when the turn needs
	// one: a continuation of a session that already has a clean home keeps
	// using it (a session created before this change). A compute runner
	// (Personal false) runs a turn on a key in a clean per-session home.
	needsCleanHome := !e.cfg.Personal
	// makeClean tells e.home to make the home when it is not there: a first
	// turn makes its own, and so does any turn of a compute runner, whose
	// session may have started on its tool's own login in the real home
	// (0.6.11). On a personal runner e.home leaves a continuation with no
	// home in the real home.
	makeClean := !t.next || !e.cfg.Personal
	if e.cfg.Personal {
		existingClean := false
		if e.cfg.Homes != "" && t.next {
			_, existingClean = e.ownHome(t.session)
		}
		needsCleanHome = existingClean
	}
	// A command line runs in the runner's own home, as the runner's own
	// commands do: its build and package caches are the runner user's. A turn
	// on its tool's own login runs there too, on every runner: that is where
	// the login is (design 5.3), and a clean home holds none.
	if noModel || t.ownLogin {
		needsCleanHome = false
	}
	// A harness that rewrites what runs later outside the wall when it runs
	// in the person's home runs in the session's own home in a wall, on any
	// login (harness.Info.WallHome); on its own login it reads that login
	// through a link (linkHome).
	// A turn in its agent's own home runs there instead (below).
	inWallHome := t.copy && !noModel && h.Info().WallHome && !t.agentHome
	if inWallHome {
		needsCleanHome, makeClean = true, true
	}
	// sessionHome is the session's own home when the turn runs in it: the
	// wall lets the turn write it whole.
	sessionHome := ""
	if e.cfg.Homes != "" && needsCleanHome {
		var made bool
		cmd.Env, made, err = e.home(t.session, makeClean, h, cmd.Env)
		// A home made for a turn that does not start goes again: no session
		// owns it.
		defer func() {
			if made && !started {
				_ = e.RemoveHome(t.session)
			}
		}()
		if err != nil {
			e.cfg.Logf("run.refused agent=%s reason=home", t.harness)
			return nil, refuse(http.StatusInternalServerError, "the turn's home folder could not be made, so the turn did not start")
		}
		if dir, ok := e.ownHome(t.session); ok && envValue(cmd.Env, "HOME") == dir {
			sessionHome = dir
		}
	}
	if inWallHome {
		if sessionHome == "" {
			e.cfg.Logf("run.refused agent=%s reason=home", t.harness)
			return nil, refuse(http.StatusInternalServerError, "the turn's home folder could not be made, so the turn did not start")
		}
		if t.ownLogin {
			links := append(slices.Clone(h.Info().HomeLinks), machineHomeLinks...)
			if err := linkHome(sessionHome, envValue(hostEnv, "HOME"), links); err != nil {
				e.cfg.Logf("run.refused agent=%s reason=home_links", t.harness)
				return nil, refuse(http.StatusInternalServerError, "the tool's login could not be linked into the turn's home, so the turn did not start")
			}
			if why := e.loginMissing(h.Info(), sessionHome); why != "" {
				e.cfg.Logf("run.refused agent=%s reason=not_logged_in", t.harness)
				return nil, refuse(http.StatusBadRequest, why)
			}
		}
	}
	// A turn of an agent whose home is its own runs its harness in that
	// home, in every mode and on every login: the harness's switch points
	// there (ConfigEnv, or HOME for a harness with none), and on the tool's
	// own login it runs on the home's own login when the runner's probe says
	// the home is signed in, else on the local login: the person's login at
	// its default place, reached from the home (setUpAgentHome).
	// HOME stays as decided above for a harness with a switch of its own,
	// so git, ssh and the shell work as they do (DESIGN_packages 16.3).
	agentHome, agentHomeMoved, homeLogin := "", false, false
	// A walled turn's own temp folder (newTurnTemp), its TMPDIR, at a short
	// path (turntemp.go): made here, since its login folder goes in it too.
	// It goes when the turn ends, after the folders in it, or now if the
	// turn does not start. The shared /tmp and the runner's own temp folder
	// are not writable in the wall, so there is no fallback to them.
	var turnTemp *ownTemp
	defer func() {
		if !started {
			e.endTurnTemp(turnTemp)
		}
	}()
	if t.copy && e.cfg.Wall != nil {
		tmp, err := e.newTurnTemp(t.id)
		if err != nil {
			e.cfg.Logf("run.refused agent=%s reason=temp_folder", t.harness)
			return nil, refuse(http.StatusInternalServerError, noTemp)
		}
		turnTemp = tmp
		turnTempMade()
	}
	// loginDir is the turn's own login folder (borrowsLogin), removed when
	// the turn ends, or now if it does not start.
	var loginDir toolsFolder
	defer func() {
		if !started && loginDir.name != "" {
			loginDir.remove()
		}
	}()
	if t.agentHome && !noModel {
		// The login folder goes where the turn's own files go: its walled
		// turn's own temp folder, else the runner's ToolsFiles (toolsAt).
		loginAt := toolsPlace{base: e.cfg.ToolsFiles}
		if turnTemp != nil {
			loginAt = toolsPlace{base: filepath.Dir(turnTemp.path), sub: turnTemp.name, held: turnTemp.open}
		}
		set := e.setUpAgentHome(t.agentID, envValue(hostEnv, "HOME"), h, cmd.Env, t.ownLogin, t.homeLogin, perm.HomeFiles, loginAt)
		switch {
		case set.why != "":
			e.cfg.Logf("run.refused agent=%s reason=agent_home", t.harness)
			return nil, refuse(http.StatusInternalServerError, set.why)
		case set.loginWhy != "":
			e.cfg.Logf("run.refused agent=%s reason=home_login_unheard", t.harness)
			return nil, refuse(http.StatusBadRequest, set.loginWhy)
		case set.signInWhy != "":
			e.cfg.Logf("run.refused agent=%s reason=home_not_signed_in", t.harness)
			return nil, refuse(http.StatusBadRequest, set.signInWhy)
		case set.grantsWhy != "":
			e.cfg.Logf("run.refused agent=%s reason=home_files", t.harness)
			return nil, refuse(http.StatusBadRequest, set.grantsWhy+", so the turn did not start. Fix it on this runner, or change Home files in the cockpit's Settings.")
		}
		dir := set.dir
		cmd.Env, agentHomeMoved, homeLogin, loginDir = set.env, set.moved, set.homeLogin, set.login
		// The Keychain check is of the person's login, reached through the
		// home's links; a turn on the home's own login has none, and its
		// tool keeps that login in a file there (agy, harness.HomeLogin).
		if agentHomeMoved && t.ownLogin && !homeLogin {
			if why := e.loginMissing(h.Info(), dir); why != "" {
				e.cfg.Logf("run.refused agent=%s reason=not_logged_in", t.harness)
				return nil, refuse(http.StatusBadRequest, why)
			}
		}
		agentHome = dir
	}
	// Where the tool keeps its models cache for this turn: the session's own
	// home, the agent's, or the real home of a turn on its tool's own login.
	// Empty reads none after the turn (readModels).
	var modelsDir cfgPlace
	if (e.cfg.Homes != "" && needsCleanHome) || t.ownLogin || agentHome != "" {
		// The child runs in the turn's folder (cmd.Dir is set from it
		// later, below), so a relative config folder is under it.
		modelsDir = modelsPlace(h.Info(), cmd.Env, t.folder, agentHome)
		// A turn on a borrowed login keeps its tool's files in its own
		// login folder (borrowsLogin), read before the folder goes.
		if loginDir.name != "" {
			modelsDir = loginDir.place(h.Info().ConfigDir)
		}
	}
	// home_files go into a session's own home; a turn in the real home has
	// the real files. A turn in its agent's own home gets no file in a
	// harness's config folder, at any depth of a grant: that is the agent's
	// (harness.InConfig). Where HOME is the agent's home they went there
	// already, with the home's lock held (setUpAgentHome).
	var leaveOut func(string) bool
	if t.agentHome {
		leaveOut = harness.InConfig
	}
	why := ""
	if !agentHomeMoved {
		why = e.copyHomeFiles(perm, t.session, !t.ownLogin || inWallHome, leaveOut)
	}
	if why != "" {
		e.cfg.Logf("run.refused agent=%s reason=home_files", t.harness)
		return nil, refuse(http.StatusBadRequest, why+", so the turn did not start. Fix it on this runner, or change Home files in the cockpit's Settings.")
	}
	// The tool server (tool:* rule), for a harness that takes it, under a
	// name only this session uses (harness.ToolsNameFor), so no server of
	// the person's is in its way, whatever their config holds, and the
	// tools are the same bytes in every turn of the session.
	rules := gateway.Rules{Allow: perm.Allow, Ask: perm.Ask, Forbid: perm.Forbid}
	// Every turn gets it unless the person forbids every tool (tool:*):
	// control's tool gate decides each call by the same rules, so a policy
	// that allows one tool only (tool:call_api:GET) still reaches that tool,
	// and an asked one is held for the person (review P2, 2026-12-06).
	toolDec, _ := gateway.DecideTool(rules, "tool:*")
	// A turn control handed no token cannot call it, so it gets no tools.
	tools := h.Info().ToolServer && toolDec != gateway.Refuse && childTok != ""
	var toolsName string
	var toolsDir toolsFolder
	// Where the turn's tool server files go (newToolsFolder): a walled
	// turn's own temp folder, else the runner's ToolsFiles.
	toolsAt := toolsPlace{base: e.cfg.ToolsFiles}
	if tools {
		toolsName = e.toolsName(t.session)
	}
	toolsURL := strings.TrimSuffix(apiURL, "/") + ToolPath
	// The turn is told the mode of the workspace it runs in, from its wall,
	// not its agent's saved mode: a Direct agent asked from a Copy session
	// runs in the asker's copy. A session's workspace never changes, so
	// neither does the text. Whether it may apply, the guide and call_api say.
	mode := settings.ModeDirect
	switch {
	case t.sandbox:
		mode = settings.ModeSandbox
	case t.copy:
		mode = settings.ModeCopy
	}
	hint = withTurn(hint, mode, tools)
	// Every walled turn is told where its scratch files go: the shared /tmp
	// is not writable in the wall, and its own temp folder is.
	if t.copy {
		hint = joinText(hint, WallScratchLine)
	}
	// The folder's AGENTS.md, then the instructions, then who asked and that
	// the copy is a new one: the same for every harness, each once.
	doc, why := folderDoc(h, t.folder)
	if why != "" {
		e.cfg.Logf("run.doc session=%s turn=%s left_out=%s", t.session, t.id, why)
	}
	askText, copyText := askedLine(asked, tools, t.askedApart), t.newCopy
	// Both change from turn to turn, so they go after the history: notes
	// the turn's first model call carries (notes), where own replay
	// keeps it at its place for the rest of the turn and in the session's
	// next turns' history. In the system prompt it changed the start of
	// every request, and the prompt cache read nothing of the conversation
	// (2026-12-14). A harness own replay does not serve keeps it in its
	// instructions: nothing there carries a note.
	var notes []string
	if t.note != nil && e.Continuity(t.harness) == ByReplay && replayLayout(t.harness, t.access) {
		for _, text := range []string{askText, copyText} {
			if text != "" {
				notes = append(notes, text)
			}
		}
		askText, copyText = "", ""
	}
	// A note is recorded where a call carries it (context.added, kind note),
	// so the turn's start records these only when its instructions hold
	// them.
	added := addedContext(doc, hint, askText, copyText)
	hint = joinText(doc, hint, askText, copyText)
	// The gateway decides every shell command of this turn: forbid refused,
	// ask held for a person, allow run, a command on no list held for a person,
	// and a command allowed once on an earlier card run this turn only. For
	// claude and codex alike (gateway/guard.go, gateway/approvals.go); a harness
	// whose format the guard does not read refuses a turn with forbid or ask
	// (Harness.Refuse). Every turn is guarded: a Copy or Direct turn runs
	// under settings.NoRules, which allow every command but keep the
	// person's forbid list, since a forbid applies in every mode.
	// There nothing waits for a person (2026-12-24: "$DIR/tool", a name known
	// only at run time, was held for 60 s and refused in a Direct turn).
	e.turnRules.set(t.session, t.id, perm.Allow, perm.Ask, perm.Forbid, t.allowOnce, !t.sandbox)
	// With the tool server, on every turn, the gateway refuses a call of a
	// tool, or a mode of one, an AgentBus tool replaces, and names the
	// replacement (Info.Replacements; Args hides the whole tools).
	if tools {
		e.turnRules.replace(t.session, t.id, h.Info().Replacements)
	}
	if hint != "" {
		if why := h.OwnInstructions(cmd.Env, t.folder); why != "" {
			hint, added = "", nil
			// A harness with no place for instructions is told of its new
			// copy before its prompt, as it is given the earlier turns, and
			// its turn.started keeps the words in context.
			if copyText != "" {
				t.context = "[AgentBus: " + copyText + "]\n\n" + t.context
			}
			e.cfg.Logf("run.hint session=%s turn=%s left_out=%s", t.session, t.id, why)
		}
	}
	// The tool server gives its own instructions when the agent connects.
	if tools {
		text := settings.ToolServerInstructions()
		added = append(added, event.Added{Kind: event.AddedMCPInstructions, Bytes: len(text), Text: text})
	}
	w, why := writesFor(h, t.folder, perm, e.cfg.Protect)
	if why != "" {
		e.cfg.Logf("run.edit session=%s turn=%s left_out=%s", t.session, t.id, why)
	}
	// A harness with no model runs its prompt as a command line: its own
	// prompt alone, never the earlier conversation (t.context) ahead of it.
	prompt := t.context + t.prompt
	if noModel {
		prompt = t.prompt
	}
	spec := turnSpec(hint, t.resumeID, t.model, w, perm, prompt)
	spec.Access = t.access
	// Copy mode: every process of the turn runs in one wall AgentBus builds
	// (package wall), so the harness's own sandbox is off (Turn.InWall): one
	// Seatbelt profile cannot hold a second (macOS), and a nested bwrap
	// weakens the outer one (Linux).
	var walled *Wall
	var expected []harness.ExpectedPath
	if t.copy {
		if e.cfg.Wall == nil {
			e.cfg.Logf("run.refused agent=%s reason=no_wall", t.harness)
			return nil, refuse(http.StatusServiceUnavailable, noWall)
		}
		// Its tools keep their caches in the session's own cache, which
		// Close removes, by every tool's cache variable.
		if t.cache != "" {
			if err := os.MkdirAll(t.cache, 0o700); err != nil {
				e.cfg.Logf("run.refused agent=%s reason=cache_folder", t.harness)
				return nil, refuse(http.StatusInternalServerError, "the session's own cache folder could not be made")
			}
			cmd.Env = setEnv(cmd.Env, cacheVars(t.cache, cmd.Env))
			if err := linkCacheConfig(t.cache, hostEnv); err != nil {
				e.cfg.Logf("run.refused agent=%s reason=cache_config", t.harness)
				return nil, refuse(http.StatusInternalServerError, "a tool's config could not be linked into the session's own cache folder, so the turn did not start")
			}
		}
		// Its temp files go in its own temp folder, made above.
		tmp := turnTemp.path
		cmd.Env = setEnv(cmd.Env, tempVars(tmp))
		toolsAt = toolsPlace{base: filepath.Dir(tmp), sub: turnTemp.name, held: turnTemp.open}
		if len(e.cfg.WallPath) > 0 {
			cmd.Env = setEnv(cmd.Env, []string{"PATH=" + wallPath(e.cfg.WallPath, envValue(cmd.Env, "PATH"))})
		}
		// A harness whose state folders hold no login or config keeps them
		// in a folder of the session's own, in its workspace's temps (t.temp),
		// which Close removes (harness.StateDir.Session). It outlives the
		// turn: the session's next turn reads it. The runner makes only that
		// folder, in a place the turn cannot write, so no link a turn left
		// can lead it out; the tool makes what is below.
		stateDir := ""
		if env := harness.SessionStateEnv(h.Info(), filepath.Join(t.temp, t.session+sessionStateSuffix)); len(env) > 0 {
			stateDir = filepath.Join(t.temp, t.session+sessionStateSuffix)
			if t.temp == "" {
				e.cfg.Logf("run.refused agent=%s reason=state_folder", t.harness)
				return nil, refuse(http.StatusInternalServerError, noStateFolder)
			}
			if err := os.MkdirAll(t.temp, 0o700); err != nil {
				e.cfg.Logf("run.refused agent=%s reason=state_folder", t.harness)
				return nil, refuse(http.StatusInternalServerError, noStateFolder)
			}
			if err := os.Mkdir(stateDir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				e.cfg.Logf("run.refused agent=%s reason=state_folder", t.harness)
				return nil, refuse(http.StatusInternalServerError, noStateFolder)
			}
			if fi, err := os.Lstat(stateDir); err != nil || !fi.IsDir() {
				e.cfg.Logf("run.refused agent=%s reason=state_folder", t.harness)
				return nil, refuse(http.StatusInternalServerError, noStateFolder)
			}
			cmd.Env = setEnv(cmd.Env, env)
		}
		hide := wallHide(h, hostEnv, cmd.Env, t.ownLogin)
		var own, data []string
		if e.cfg.WallFolders != nil {
			own, data = e.cfg.WallFolders()
		}
		// The turn writes its own folders: its temp, its cache, and the
		// session's home when it runs in one. Never the person's home: of
		// that, only each agent CLI's state (State).
		keep := []string{tmp}
		if t.cache != "" {
			keep = append(keep, t.cache)
		}
		if stateDir != "" {
			keep = append(keep, stateDir)
		}
		if sessionHome != "" {
			keep = append(keep, sessionHome)
		}
		// The agent's own home, whole: it is read only inside a wall for a
		// Copy or Sandbox agent (DESIGN_packages 16.5). Another agent's home
		// is in Own, hidden, and on no list.
		if agentHome != "" {
			keep = append(keep, agentHome)
		}
		level := WallCopy
		if t.sandbox {
			level = WallSandbox
		}
		// The writes a wall refuses every harness on purpose, as this turn's
		// home and the runner's name their folders: the record labels them
		// (recordRefused). The wall reads none of it.
		expected = harness.Expected(cmd.Env, hostEnv)
		// Each agent CLI's state in the person's home, but for the turn's
		// own harness when it keeps its config in the agent's home: the
		// person's config folder then gets no write from the turn.
		state := harness.State(hostEnv)
		if agentHome != "" {
			state = harness.StateOutside(hostEnv, h.Info())
		}
		// What a CLI cannot start without, of that list, is made now if it
		// is missing: on Linux the wall allows only what is there
		// (harness.StateDir.Make).
		for _, rel := range makeState(harness.StateMade(hostEnv), state) {
			e.cfg.Logf("run.state_made session=%s turn=%s path=%q", t.session, t.id, rel)
		}
		walled = &Wall{Level: level, Folder: t.folder, Keep: keep, Own: own, Data: data, Hide: hide, NoSockets: t.wallNoSockets,
			State: state, Home: envValue(cmd.Env, "HOME")}
		// Two facts: the harness's own sandbox is off in any wall; its own
		// permission checks are off in Copy only, which allows all but its
		// forbids (the gateway's guard refuses those).
		spec.InWall = true
		spec.NoChecks = !t.sandbox
	}
	// The person's own MCP servers in the turn's home: every turn loads them
	// now that read-only is retired (harness.Turn.OwnServers). Names only,
	// in the service log.
	spec.OwnServers = harness.OwnServers(h, cmd.Env, agentHome)
	if len(spec.OwnServers) > 0 {
		e.cfg.Logf("run.own_servers session=%s turn=%s names=%q", t.session, t.id, strings.Join(spec.OwnServers, ","))
	}
	if tools {
		spec.Tools, spec.ToolsName = toolsURL, toolsName
	}
	// A harness that reads its tool server from a file only gets a folder of
	// the turn's own for it (harness.ToolsFiler): in a wall, in the turn's
	// own temp folder, which every other turn's wall hides (wall.Spec.Hidden);
	// with none, in the runner's ToolsFiles, which every wall hides whole.
	// Never the person's folder or the copy, so no apply carries it. The
	// same folder holds what an ArgFiler keeps off its command line (below).
	// It goes when the turn ends, or now if the turn does not start.
	defer func() {
		if !started {
			toolsDir.remove()
		}
	}()
	if tf, ok := h.(harness.ToolsFiler); ok && tools && childTok != "" {
		if toolsDir, err = newToolsFolder(toolsAt); err == nil {
			spec.ToolsDir = toolsDir.path()
			err = toolsDir.write(tf.ToolsFiles(spec, childTok))
		}
		if err != nil {
			e.cfg.Logf("run.refused agent=%s reason=tools_files", t.harness)
			return nil, refuse(http.StatusInternalServerError, "the turn's tool server config could not be written, so the turn did not start")
		}
	}
	// A setting the harness has no way to keep refuses the turn, before
	// anything is stored: the one check, for every harness and mode
	// (harness.Refusal).
	if why := harness.Refusal(h, spec); why != "" {
		e.cfg.Logf("run.refused agent=%s reason=harness_setting", t.harness)
		return nil, refuse(http.StatusBadRequest, why)
	}
	unkept := harness.Unkept(h)
	// What a command this turn hands to AgentBus may do, from the very spec
	// the harness starts with, kept on turn.started for control to decide
	// the command by.
	commandLimit := commandLimit(h, spec)
	args := h.Args(spec)
	// The settings the harness takes in its environment rather than its
	// command line (harness.TurnEnver).
	cmd.Env = setEnv(cmd.Env, harness.TurnEnv(h, spec, cmd.Env))
	// The turn's tag: every process it starts carries its turn and workspace,
	// even one that leaves its tree, so its end stops them all (proctag). Set
	// after the runner's own AGENTBUS_ variables were dropped (turnEnv), so a
	// turn carries its own and never its runner's. A runner that itself runs
	// inside a turn (a scratch up a builder started) passes that turn on as
	// Within, so the outer turn's end stops this one's processes too.
	cmd.Env = setEnv(cmd.Env, append(proctag.Env(t.id, t.workspace), proctag.Nested(os.Environ())...))
	// A turn on its agent home's own login carries the harness's Pin after
	// the wire's arguments, before its own (harness.HomeLogin): codex's file
	// storage, set where the agent's config cannot change it.
	all := append([]string{}, l.Args...)
	if homeLogin {
		all = append(all, harness.HomeCommand(h.Info(), agentHome, nil)...)
	}
	all = append(all, args...)
	// Fold any repeated --settings into one (Claude Code in Copy mode: the
	// gateway env block from the wire and the sandbox-off block from Args).
	all = harness.CombineSettings(h, all)
	// What the harness keeps off its command line goes in files in the
	// turn's own folder (harness.ArgFiler): on macOS any process of the same
	// user reads another's arguments.
	if af, ok := h.(harness.ArgFiler); ok {
		var ferr error
		if toolsDir.name == "" {
			toolsDir, ferr = newToolsFolder(toolsAt)
		}
		if ferr == nil {
			var files map[string][]byte
			all, files = af.ArgFiles(all, toolsDir.path())
			ferr = toolsDir.write(files)
		}
		if ferr != nil {
			e.cfg.Logf("run.refused agent=%s reason=arg_files", t.harness)
			return nil, refuse(http.StatusInternalServerError, "the turn's settings could not be written, so the turn did not start")
		}
	}
	cmd.Args = append([]string{l.Path}, all...)
	cmd.Dir = t.folder
	// The harness starts inside the wall: the launcher runs it there, in the
	// copy, where srt anchors its own denies (.git/hooks, .git/config).
	// A turn with no wall says so: its level is direct, so the record tells
	// a Direct turn from one stored before levels were recorded.
	wallRec := &event.Wall{Level: WallDirect}
	var wallDir string
	if walled != nil {
		// srt points TMPDIR at CLAUDE_CODE_TMPDIR, which tempVars set to the
		// turn's own temp folder, so its /tmp/claude is never used.
		if wallDir, err = os.MkdirTemp(e.cfg.WallFiles, "wall-"); err != nil {
			return nil, refuse(http.StatusInternalServerError, noWall)
		}
		defer func() {
			if !started {
				_ = os.RemoveAll(wallDir)
			}
		}()
		walled.Dir = filepath.Join(wallDir, "wall")
		args, sum, err := e.cfg.Wall(*walled, cmd.Args)
		if err != nil {
			// Its words are fixed (package wall), never Go's own.
			e.cfg.Logf("run.refused agent=%s reason=wall", t.harness)
			return nil, refuse(http.StatusServiceUnavailable, noWall+": "+err.Error())
		}
		// What the turn may use instead of what its wall refuses, from the
		// list that wall enforces and the wall's own report of what it
		// refused, for its runner to give it once its agent read a refusal
		// (wallhint.go). Read before WallEnv, which gives TMPDIR to the
		// wall's own Node.js and holds the turn's for its command.
		if e.cfg.WallWritable != nil {
			if list, err := e.cfg.WallWritable(*walled); err == nil {
				e.wallHints.set(t.session, t.id, newWallHint(list, envValue(cmd.Env, "TMPDIR"), t.id, walled.Dir, expectedMatch(expected)))
			}
		}
		if e.cfg.WallEnv != nil {
			cmd.Env = e.cfg.WallEnv(cmd.Env)
		}
		cmd.Path, cmd.Args, cmd.Err = args[0], args, nil
		// No path goes on the record: it reaches control (event.Wall).
		wallRec = &event.Wall{Level: walled.Level, Engine: WallEngine, Settings: sum}
	}
	// PWD names the folder the child starts in, as a shell sets it: the one
	// it would inherit is the service's own. opencode run takes its project
	// folder from PWD before its working folder (opencode 2.1.1, cli/src/run/
	// run.ts: process.env.PWD ?? process.cwd(), then chdir), so an inherited
	// PWD sends its turn to the folder agentbus started in, and an empty one
	// fails ("Failed to change directory to ", seen live 2026-11-24).
	cmd.Env = setEnv(cmd.Env, []string{"PWD=" + t.folder})
	// The turn's tokens and every key its environment carries are this
	// process's known values from now on (redact.Known): the store hides
	// them wherever the turn's record or its kept requests would quote them.
	// Held while the turn runs, so no number of other values remembered
	// meanwhile pushes them out (reported privately 2026-12-17).
	releaseKnown := redact.Known.Hold(append(secretValues(cmd.Env), childTok)...)
	defer func() {
		if !started {
			releaseKnown()
		}
	}()
	// Stdin is empty (nil), but for a harness that reads its prompt there
	// (below). Stdout is read for the vendor's session id, the only thing
	// from it that reaches an event; the work is in the events. Stdout and
	// stderr together, their last RunOutputMax bytes, go to the run's own
	// log and nowhere else.
	ids := &idScanner{harness: h}
	out := &logfile.Tail{Max: RunOutputMax}
	// The end of its stderr alone, for run.ended when it exits with
	// an error (errtail.go).
	errs := &logfile.Tail{Max: ErrorTailKept}
	// Its own session, and so its own process group: stopping it reaches
	// what it started, and the session marks its descendants for procTree,
	// even those that leave the group, as codex's tools do.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	holdID := "hold_" + randomHex(8)
	// Before the child starts, so its first model call finds the agent and
	// folder, and a store that cannot write starts nothing.
	// A turn on a borrowed login ran in a login folder of its own, which
	// goes when it ends (borrowsLogin): it names no agent home, and its
	// run.ended no resume, so no later turn tries the vendor's resume.
	runAgentHome := agentHomeID(agentHome, t.agentID)
	if loginDir.name != "" {
		runAgentHome = ""
	}
	if _, _, err := e.cfg.Store.Append(event.Event{ID: newEventID(), Kind: event.RunStarted,
		Time: e.cfg.Now().UTC(), Session: t.session, Turn: t.id, Hold: holdID, Harness: t.harness, Folder: t.folder, FolderRef: t.folderRef,
		AgentID: t.agentID, Access: t.access, KeyEnv: t.keyEnv, Model: t.model, Continuity: runContinuity, OwnLogin: t.ownLogin, SessionHome: inWallHome, AgentHome: runAgentHome, Origin: t.origin}); err != nil {
		return nil, storeFailed
	}
	// run.started is stored, so on any failure below the hold must close,
	// or the session would read open until the next restart.
	closeHoldWhy := func(why string) {
		if _, _, err := e.cfg.Store.Append(event.Event{ID: newEventID(), Kind: event.RunEnded,
			Time: e.cfg.Now().UTC(), Session: t.session, Turn: t.id, Hold: holdID, Error: why, State: store.RunFailed}); err != nil {
			e.cfg.Logf("run.unclosed session=%s turn=%s hold=%s reason=store", t.session, t.id, holdID)
		}
	}
	closeHold := func() { closeHoldWhy("the agent could not be started") }
	// The history budget the turn starts under, from the same settings as its
	// rules, recorded only where own replay builds its history: own replay
	// fits by this record (replay/budget.go), so the record says what ran.
	// That is a turn continued by replay, or a session's first turn, whose
	// own later turns replay it. A turn continued by the vendor's resume or
	// with the earlier turns as text (or one with no model) has no history
	// own replay fits, so it records none.
	var budget float64
	if (t.continuity == ByReplay || t.continuity == "") && e.Continuity(t.harness) == ByReplay && replayLayout(t.harness, t.access) {
		budget = snap.HistoryBudget
	}
	// The turn's own turn.started, with the person's words as sent, before the
	// child starts: the turn is listed from the moment it is started, and the
	// turn.started the gateway reads from the child's first model call is the
	// same (session, turn), so the store keeps this one only.
	if _, _, err := e.cfg.Store.Append(event.Event{ID: newEventID(), Kind: event.TurnStarted,
		Time: e.cfg.Now().UTC(), Session: t.session, Turn: t.id, Text: t.prompt, Harness: t.harness, Folder: t.folder, FolderRef: t.folderRef, Workspace: t.workspace,
		ReplayFrom: t.replayFrom, Continuity: t.continuity, RecoveredFrom: t.recoveredFrom,
		RecoveredReason: t.recoveredWhy, IdempotencyKey: t.key, AgentID: t.agentID, Access: t.access, KeyEnv: t.keyEnv,
		Context: t.context, Model: t.model, Origin: t.origin, SettingsVersion: snap.Revision, RulesVersion: string(snap.PolicyVersion), HistoryBudget: budget, Unkept: unkept,
		CommandsRun: commandLimit == "", CommandLimit: commandLimit, Wall: wallRec}); err != nil {
		closeHold()
		return nil, storeFailed
	}
	// The earlier turn whose history the turn lacks: its record says so, as
	// its context does (lostHead).
	if t.missing != "" {
		if _, _, err := e.cfg.Store.Append(event.Event{ID: newEventID(), Kind: event.HistoryMissing,
			Time: e.cfg.Now().UTC(), Session: t.session, Turn: t.id, Missing: []string{t.missing},
			Text: "This turn did not get the whole history of its session: " + t.missingWhy +
				". It got the earlier turns as text instead, each message the person sent and the agent's final reply."}); err != nil {
			closeHold()
			return nil, storeFailed
		}
	}
	// What AgentBus gave the turn besides the person's words, so a screen
	// can mark it inside the harness's own prompt.
	if len(added) > 0 {
		if _, _, err := e.cfg.Store.Append(event.Event{ID: newEventID(), Kind: event.ContextAdded,
			Time: e.cfg.Now().UTC(), Session: t.session, Turn: t.id, Added: added}); err != nil {
			closeHold()
			return nil, storeFailed
		}
	}
	// The turn's start reaches control's record before the child can call
	// control (Request.Recorded).
	if t.recorded != nil {
		if err := t.recorded(t.session); err != nil {
			closeHoldWhy(startNotRecorded)
			return nil, refuse(http.StatusServiceUnavailable, startNotRecorded)
		}
	}
	// Who asked, and that the copy is a new one, for the turn's first model
	// call, before the child can make it.
	for _, text := range notes {
		t.note(text)
	}
	// The output goes through pipes of our own, read by our own goroutines,
	// so cmd.Wait returns when the child's process exits, not when the last
	// process holding its output closes it. The turn's token is revoked at
	// that moment: a process the child left behind keeps the pipes open, and
	// must not keep the token working.
	pipes, err := newOutputPipes()
	if err != nil {
		closeHold()
		return nil, storeFailed
	}
	cmd.Stdout, cmd.Stderr = pipes.outW, pipes.errW
	// The prompt of a harness that reads it on stdin
	// (harness.StdinPrompter), through a pipe of our own written by our own
	// goroutine, so cmd.Wait does not wait on it either. Our copy of its
	// read end closes when this returns; the child holds its own. Its write
	// end closes when the child exits (below), so a write still blocked, as
	// a process the child left holds stdin without reading it, ends then.
	var stdinW *os.File
	if p, ok := harness.StdinPrompt(h, spec); ok {
		r, w, err := os.Pipe()
		if err != nil {
			pipes.closeWriters()
			pipes.closeReaders()
			closeHold()
			return nil, storeFailed
		}
		defer r.Close()
		stdinW = w
		go func() {
			_, _ = io.WriteString(w, p)
			_ = w.Close()
		}()
		cmd.Stdin = r
	}
	closeStdin := func() {
		if stdinW != nil {
			_ = stdinW.Close()
		}
	}
	// A process in a session of its own is found only through its parent,
	// so the log says when the tree took one in: a stop from then on ends it.
	joined := func(pid int) { e.cfg.Logf("run.tree session=%s turn=%s pid=%d joined", t.session, t.id, pid) }
	// The memory killer's count before the child starts, to compare with the
	// count once it has exited (memoryNote).
	killsBefore, killsKnown := e.cfg.MemoryKills()
	code, msg, lt := e.runs.start(cmd, cmd.Start, t.session, t.id, joined, func(root int, start int64) *treeFile {
		return newTreeFile(e.cfg.TreeDir, t.id, t.workspace, root, start)
	})
	if lt != nil && !raiseOOM(cmd.Process.Pid) { // the kernel's memory killer picks it before the runner (oom.go)
		e.cfg.Logf("run.oom_score_not_raised session=%s turn=%s", t.session, t.id)
	}
	pipes.closeWriters() // the child holds its own copies
	if code != 0 {
		pipes.closeReaders()
		closeStdin()
		closeHoldWhy(msg)
		return nil, refuse(code, msg)
	}
	// The harness's own end of its turn on its stdout starts the done grace:
	// a child still running DoneGrace after it is ended as its harness ended
	// it (lingered).
	ids.done = func() { go e.endLingering(lt) }
	wrote := &byteCount{}
	copied := pipes.copy(io.MultiWriter(ids, out, wrote), io.MultiWriter(out, errs, wrote))
	started = true
	begun := e.cfg.Now()
	kind := "run"
	if t.next {
		kind = "message"
	}
	e.cfg.Logf("%s.start session=%s agent=%s turn=%s hold=%s pid=%d", kind, t.session, t.harness, t.id, holdID, cmd.Process.Pid)
	res := &Turn{Session: t.session, ID: t.id, BaseURL: baseURL, temp: turnTemp.pathOf(), done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		killsAfter, killsKnownAfter := e.cfg.MemoryKills()
		closeStdin()
		e.turnRules.clear(t.session, t.id)
		e.wallHints.clear(t.session, t.id)
		// From here a stop is refused: the child has exited. stopped says a
		// stop came before that.
		stopped, lingered := lt.exit()
		code := ExitCode(cmd.ProcessState, err)
		ended := e.cfg.Now()
		// The turn's end is the end of everything it started (0.6.16, the
		// process sweep): nothing it started runs on hidden. Its tree goes
		// first, then every process that still carries its tag, such as one
		// that left the tree within one poll (proctag). A long-lived process
		// belongs in a turn, or in a command AgentBus runs for it, and ends
		// with that. Before 0.6.16 a child that ended by itself kept what it
		// left running; test servers and runners from cut-off gates then
		// ran on for days (found 2026-12-08 and 12-10).
		lt.end.finish()
		// A process the child left behind can keep its output open; the
		// output is given up on that long after the child exits.
		copied(e.cfg.OutputGrace)
		// The prompt is the last argument, unless the harness reads it on
		// stdin; the log never holds it.
		logged := all
		if _, onStdin := harness.StdinPrompt(h, spec); !onStdin && len(all) > 0 {
			logged = all[:len(all)-1]
		}
		e.keepOutput(t, logged, code, ended, out)
		unsettled := e.cfg.Settle != nil && !e.cfg.Settle(t.session, t.id)
		e.cfg.Logf("%s.exit session=%s agent=%s turn=%s hold=%s exit=%d stopped=%t duration=%s", kind, t.session, t.harness, t.id, holdID,
			code, stopped, ended.Sub(begun).Round(time.Millisecond))
		// The turn's end, with how it ended and, when it failed, why: the
		// record says it, not only the runner's log.
		var tail, why string
		state := store.RunFailed
		// A child the done grace ended (lingered) ended its turn itself: its
		// harness wrote the line that says so. It ended as that line says, not
		// by the signal that ended its process: well, or with an error even
		// when the signal's handler exited 0.
		if lingered && !stopped {
			switch {
			case ids.Failed() == "":
				code = 0
			case code == 0:
				code = 1
			}
		}
		switch {
		case stopped:
			state = store.RunStopped
		case code == 0:
			state = store.RunFinished
		default:
			b, cut := errs.Lines()
			hide := append(secretValues(cmd.Env), childTok)
			tail = errorTail(b, cut, hide...)
			// The harness's own error end on its stdout says why first: its
			// stderr may hold nothing (claude) or a line that is not the
			// reason (codex's "Reading additional input from stdin...").
			why = h.Info().Plain(errorReason(b, cut, code, hide...))
			if r := resultReason(ids.Failed(), hide...); r != "" {
				why = h.Info().Plain(r)
			}
			// What is known of the kernel's memory killer while it ran: how
			// many it stopped in the runner's cgroup, not whose.
			why = withMemoryNote(why, memoryNote(killsBefore, killsAfter, killsKnown && killsKnownAfter))
		}
		// A harness with no model: its result is the end of its output, kept
		// on its run.ended so the record holds what it printed (a person's
		// "!" line reads it there; an asked one's result carries it too).
		var output string
		var outputBytes int64
		if noModel {
			b, _ := out.Bytes()
			// A start cut inside a line may be the end of a key: its first
			// word goes.
			cut := len(b) > NoModelOutput && b[len(b)-NoModelOutput-1] != '\n'
			if len(b) > NoModelOutput {
				b = b[len(b)-NoModelOutput:]
			}
			output, outputBytes = redact.CutStart(strings.ToValidUTF8(string(b), ""), cut), wrote.n.Load()
		}
		// The writes its wall refused, before its end, so the record has
		// them with the turn.
		if walled != nil {
			e.recordRefused(t, walled.Dir, ended, expected)
		}
		if _, _, err := e.cfg.Store.Append(event.Event{ID: newEventID(), Kind: event.RunEnded,
			Time: ended.UTC(), Session: t.session, Turn: t.id, Hold: holdID, ExitCode: &code, ResumeID: resumeOf(ids.ID(), loginDir),
			Unsettled: unsettled, Stopped: stopped, Lingered: lingered && !stopped, ErrorTail: tail, State: state, Error: why,
			Output: output, OutputBytes: outputBytes, Resources: ResourcesOf(cmd.ProcessState)}); err != nil {
			// The session reads open until the next start.
			e.cfg.Logf("run.unclosed session=%s turn=%s hold=%s reason=store", t.session, t.id, holdID)
		}
		// The turn's own folders go once its run.ended is stored: a turn
		// could fill them, and a tool it left running could keep adding, so
		// removing them sooner held the token live meanwhile, the local one
		// and control's, which control refuses from the run.ended on
		// (review P2, 2026-12-04).
		if wallDir != "" {
			_ = os.RemoveAll(wallDir)
		}
		if toolsDir.name != "" {
			toolsDir.remove()
		}
		releaseKnown()
		e.readModels(t.harness, modelsDir)
		if loginDir.name != "" {
			loginDir.remove()
		}
		e.endTurnTemp(turnTemp)
		e.runs.release(cmd, t.session)
		res.end = Ended{ExitCode: code, Stopped: stopped, Unsettled: unsettled}
		res.end.Output, res.end.OutputBytes = output, outputBytes
		close(res.done)
	}()
	return res, nil
}

// copyHomeFiles copies the policy's home_files into session's own home at
// the start of each turn, sandbox on or off, and takes back any the policy no
// longer lists (homefiles.CopyGrants), or says why it cannot (fixed wording). A
// session with no home of its own gets none, since they would land in this
// user's own home: a service without homes, or a session begun before them.
func (e *Engine) copyHomeFiles(p settings.Policy, session string, inOwnHome bool, leaveOut func(rel string) bool) string {
	if !inOwnHome {
		return ""
	}
	if e.cfg.Homes == "" || !SessionShape.MatchString(session) {
		if len(p.HomeFiles) > 0 {
			e.cfg.Logf("run.home_files session=%s left_out=no_homes", session)
		}
		return ""
	}
	home, ok := e.ownHome(session)
	if !ok {
		if len(p.HomeFiles) > 0 {
			e.cfg.Logf("run.home_files session=%s left_out=no_home", session)
		}
		return ""
	}
	if err := homefiles.CopyGrantsOutside(home, e.grantsRecord(session), e.UserHome(), p.HomeFiles, settings.SignInFile, leaveOut); err != nil {
		return err.Error()
	}
	return ""
}

// grantsRecord is the file that records the home_files copied into
// session's home (homefiles.CopyGrants): the home's record in HomesMade,
// which says the runner made the home, and holds what it copied in. No turn
// can reach it. A record beside the home, in Homes, could be a link a Copy
// turn planted there (it can make new names in Homes), which the runner
// would read and write through (found in review 2026-12-01). With no
// HomesMade, every name in Homes is used as the runner's (ownHome), and the
// record goes beside the home, as before.
func (e *Engine) grantsRecord(session string) string {
	if e.cfg.HomesMade != "" {
		return filepath.Join(e.cfg.HomesMade, session)
	}
	return filepath.Join(e.cfg.Homes, session) + ".grants"
}

// setEnv is env with each of set's variables in place of any earlier value.
func setEnv(env, set []string) []string {
	out := make([]string, 0, len(env)+len(set))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if !slices.ContainsFunc(set, func(s string) bool { return strings.HasPrefix(s, k+"=") }) {
			out = append(out, kv)
		}
	}
	return append(out, set...)
}

// Stop stops a running turn: SIGTERM to all of it, then SIGKILL after the
// grace period to what still runs (ending). It returns at once; the turn's
// run.ended, with stopped true, comes once all of it has ended. running
// is false when this engine runs no such turn.
func (e *Engine) Stop(turnID string) (running bool) {
	lt := e.runs.find(turnID)
	return lt != nil && lt.begin(endStop)
}

// Interrupt ends a running turn as Stop does, but is not a stop by a person:
// the turn's run.ended does not say stopped, and its exit code says the
// signal. running is false when this engine runs no such turn.
func (e *Engine) Interrupt(turnID string) (running bool) {
	lt := e.runs.find(turnID)
	return lt != nil && lt.begin(endInterrupt)
}

// StopAll refuses new turns, ends every running one as Interrupt does, and
// returns once each has stored its run.ended. Call it before the store closes.
func (e *Engine) StopAll() {
	e.runs.mu.Lock()
	e.runs.stopping = true
	e.runs.mu.Unlock()
	for _, lt := range e.runs.all() {
		lt.begin(endShutdown)
	}
	e.runs.wg.Wait()
	e.closeTurnTemps()
}

// turnArgs is what h runs, after the Launch's own arguments: a new
// conversation when resumeID is empty, else the next turn of that one. The
// prompt is last, after "--", so it is never read as a flag, or on stdin
// for a harness that reads it there (harness.StdinPrompter). hint, when
// not empty, goes in as an instruction of the agent's own, never inside the
// prompt (historyHint). perm is the person's permissions.toml (permissions.go).
func turnArgs(h harness.Harness, hint, resumeID, model string, w Writes, perm settings.Policy, prompt string) []string {
	return h.Args(turnSpec(hint, resumeID, model, w, perm, prompt))
}

// turnSpec is what a turn's command line is built from (turnArgs).
func turnSpec(hint, resumeID, model string, w Writes, perm settings.Policy, prompt string) harness.Turn {
	// The harness's own subagents are off on every turn, whatever the rules
	// say (harness.Info.AlwaysOff): no rule reads tool:subagent.
	return harness.Turn{Hint: hint, ResumeID: resumeID, Model: model, Writes: w,
		Allow: perm.Allow, Ask: perm.Ask, Forbid: perm.Forbid, Prompt: prompt}
}

// withAPI is perm with the agent's way to the API on the allow list, on every
// turn now that read-only is retired (B12), so the gateway runs the agent's own
// API calls without holding each for a person (a command on no list is held
// under the ask default). What the call may do is the turn token's to say
// (api/tokens.go); a review's token reads the reviewed turn through its request
// tree. forbid still wins over it.
// Wall is the wall of one walled turn, as Config.Wall builds it: Dir is a
// new folder of the turn's own for its settings, which the wall does not let
// it write; Folder is the copy, where the command starts; Keep the turn's
// own folders besides it (its temp, its cache, the session's home when it
// runs in one); State each agent CLI's state paths in the person's home
// (harness.State, from the runner's environment); Home the HOME the wall's Node.js reads; Own AgentBus's
// folders no process reads but for Folder, Keep and Read in them (the API
// client's folder); Data AgentBus's folders no process reads or writes (the
// runner's state folder, and on a laptop control's data folder); Hide the files no process reads; NoSockets the shape, as the
// runner's probe found it must be when it allowed the turn
// (Request.WallNoSockets). What it writes is Folder, Keep and State, and
// nothing else (wall.Spec.Writable).
type Wall struct {
	Level, Dir, Folder, Home    string
	Keep, Own, Data, Read, Hide []string
	State                       []harness.StatePath
	NoSockets                   bool
}

// wallPath is path with the machine's folders (Config.WallPath) just ahead
// of /usr/bin, where the xcrun shims are: what comes before it (Homebrew's
// git or python3) still wins, and only a shim is replaced. A folder of them
// already in path moves there. A path with no /usr/bin runs no shim, and is
// left as it is.
func wallPath(machine []string, path string) string {
	list := filepath.SplitList(path)
	at := slices.Index(list, "/usr/bin")
	if at < 0 {
		return path
	}
	out := make([]string, 0, len(list)+len(machine))
	for i, d := range list {
		if i == at {
			out = append(out, machine...)
		}
		if !slices.Contains(machine, d) {
			out = append(out, d)
		}
	}
	return strings.Join(out, string(filepath.ListSeparator))
}

// sessionStateSuffix names a session's own state folder beside its temp
// folder: the session's id and this, which no session id holds.
const sessionStateSuffix = ".state"

// noStateFolder is why a walled turn did not start without its session's
// state folder.
const noStateFolder = "the session's own state folder could not be made, so the turn did not start"

// WallRefusal is one write a turn's wall refused (wall.Refusal): recorded as
// wall.refused. Count is how many refused writes it stands for (paths that
// differ only in a random part of a name); 0 is one.
type WallRefusal struct {
	Path, Operation, Process string
	Count                    int
}

// RefusalsKept is the most wall.refused a turn records that are not
// expected (harness.Info.Expected); the last one's more says how many
// refused writes were past them.
const RefusalsKept = 20

// WallCopy is the level of every Copy turn's wall, WallSandbox of every
// Sandbox turn's. WallDirect is the level a turn with no wall records: one
// in a Direct folder, which runs in the person's folder as it is.
const (
	WallCopy    = "copy"
	WallSandbox = "sandbox"
	WallDirect  = "direct"
)

// WallEngine names what builds the wall, for the record.
const WallEngine = "srt"

// WallScratchLine is the fixed line of every walled turn's instructions.
// macOS mktemp with no template, or with -t, writes the system's own temp
// folder (/var/folders/.../T) whatever TMPDIR says (measured 2026-12-11,
// macOS 13, in the wall and out), so the line says to give it one.
const WallScratchLine = "Scratch files go in $TMPDIR, which is yours; /tmp and the system's temp folder are not writable. " +
	"Give mktemp a template there: mktemp \"$TMPDIR/x.XXXXXX\"."

// wallHome says the harness named runs with HOME at the session's own home
// in a wall (harness.Info.WallHome).
func wallHome(name string) bool {
	h, ok := harness.Get(name)
	return ok && h.Info().WallHome
}

// loginMissing is why a turn on its tool's own login, with HOME at home,
// cannot start: the tool keeps its login only in the Keychain
// (harness.Info.KeychainOnly), and either none of its items is found from
// that home, or the home lacks a file without which the tool never looks
// there (harness.Info.KeychainNeeds). "" when the harness says no such
// thing, when it is logged in so, or when the Keychain check gave no clear
// answer (Config.KeychainHas; always so off macOS): then the tool's own
// error says what happened. It asks only whether an item and each file
// exist, never what they hold.
func (e *Engine) loginMissing(info harness.Info, home string) string {
	if !info.KeychainOnly || len(info.Keychain) == 0 || e.cfg.KeychainHas == nil {
		return ""
	}
	in := false
	for _, item := range info.Keychain {
		found, known := e.cfg.KeychainHas(home, item)
		if !known {
			return ""
		}
		if found {
			in = true
			break
		}
	}
	// A file of KeychainNeeds is a link to the person's own (HomeLinks):
	// Stat follows it, so a link to a file the person no longer has reads
	// as missing.
	for _, f := range info.KeychainNeeds {
		if _, err := os.Stat(filepath.Join(home, f)); err != nil {
			in = false
		}
	}
	if in {
		return ""
	}
	how := "Log in to " + info.Label + " on this machine"
	if info.LoginCommand != "" {
		how = "Run `" + info.LoginCommand + "` on this machine"
	}
	return info.Label + " isn't logged in on this machine, so the turn did not start. " +
		how + ", or give this agent a key."
}

// noTemp is why a walled turn did not start: its own temp folder could not
// be made (or its runner named none).
const noTemp = "the turn's own temp folder could not be made, so the turn did not start"

// noWall is why a Copy turn did not start: its runner cannot build the wall.
const noWall = "this turn runs in a wall (Copy or Sandbox), and this runner cannot build one now"

// commandLimit is the one rule for a command AgentBus runs for turn t (the
// shell turn run_command asks for, and POST /api/v0/commands): why it would
// get more than t itself may do, in words fit for the agent, or "" when it
// would not. t is the turn as the launch builds it, the same one its harness
// is started with. The runner records the answer on the turn's turn.started,
// and control decides the command by that record:
//
//   - a turn kept from writing (edits forbidden) never writes through a
//     command;
//   - a harness with its own sandbox (Info.OwnSandbox, codex in a Direct
//     folder) runs the turn's commands in it, and a command would run outside
//     it. In AgentBus's wall that sandbox is off (Turn.InWall).
//
// A Copy turn's wall is no reason here: the turn.started records it
// (event.Wall), and control runs that turn's command only as a turn that is
// walled itself (api: shellTurn). The turn's command rules (allow, ask,
// forbid) are not a reason either: control decides the command line by the
// very rules the turn took. A method of no harness, so a new harness cannot
// leave its sandbox out: its Info says it.
func commandLimit(h harness.Harness, t harness.Turn) string {
	switch {
	case len(t.Writes.Edit) == 0:
		return "your turn may not edit its folder (edits are forbidden, or it runs read-only), and a command could write"
	case h.Info().OwnSandbox && !t.InWall:
		return h.Info().Label + " runs your commands in its own sandbox (read-only or workspace-write)"
	}
	return ""
}

// askedBy is the turn that asked for this one, from its origin; nil for a
// turn the person started, or one that delivers a result.
func askedBy(o *event.Origin) *event.Origin {
	if o == nil || o.Kind != event.OriginAsked || o.Session == "" || o.Turn == "" {
		return nil
	}
	return o
}

// askedLine tells an asked agent where it was asked from and what its folder
// holds. In its asker's workspace, with tools, it says how to read that
// session's changes through call_api. Apart (a workspace AgentBus made for
// the ask, of the agent's own narrower mode), its folder holds the asker's
// work as it was at the ask, and its token does not reach the asker's
// session, so it names no read of it. "" for a turn nobody asked for.
func askedLine(asked *event.Origin, tools, apart bool) string {
	if asked == nil {
		return ""
	}
	who := "Another agent asked for this work, from session " + asked.Session + ", turn " + asked.Turn + "."
	if apart {
		return who + " You run in a workspace of your own, which AgentBus made for this ask because your mode gives you less room than that agent's: " +
			"your folder holds that agent's work as it was when it asked, its unapplied changes included. " +
			"Read its work there: your token does not reach its session, beyond a turn your prompt names for you to review."
	}
	if !tools {
		return who
	}
	get := `call_api GET "%s"`
	changes := fmt.Sprintf(get, "/api/v0/turns/"+asked.Turn+"/changes?session="+asked.Session)
	list := fmt.Sprintf(get, "/api/v0/turns?session="+asked.Session)
	return who + " Your own turn's origin says so too (" + fmt.Sprintf(get, "/api/v0/turns") + "). Your folder may not hold its changes. " +
		"To read what that turn changed, with each file's diff, use:\n" + changes +
		"\nIts changes are empty while that turn still runs; read it again once its state is no longer running. " +
		"That session's earlier turns: " + list
}

// newCopyOf is what the turn of req, in the session c continues, is told of
// its copy: that it is a new one (newCopyLine), that a discard reset it
// (copyResetLine), or both in one text. "" when there is nothing to tell.
func newCopyOf(req Request, c store.Continuation) string {
	switch {
	case !req.Copy:
		return ""
	case c.CopyReplaced:
		return newCopyLine(req.CopyOfWork, c.CopyReset)
	case c.CopyReset:
		return copyResetLine
	}
	return ""
}

// copyResetLine tells a turn that a discard reset the copy its session works
// in (store.Continuation.CopyReset). A discard is of the whole copy, never of
// some files, but it goes back to the last applied state, and it leaves the
// files git ignores (isolation's resetTo), so it claims neither gone.
const copyResetLine = "Your working folder was reset after some or all of the earlier turns. Changes made in it before that and not applied were dropped, " +
	"even where the conversation shows them. Of those, only files git ignores may still be there. " +
	"Look at the files before you rely on them or say what is there."

// newCopyLine tells a turn that the copy its session's earlier turns worked
// in was removed and it runs in a new one (store.Continuation.CopyReplaced):
// its history still shows files that may be gone. The new copy is of the
// person's folder, or ofWork, of the other workspace's work the first copy was
// made from too. Another session of the workspace may have worked in it since,
// so it does not say the copy is unchanged. The earlier turns may be another
// agent's, or a command's, so it does not call them the agent's own. A command
// may have run in the new copy already, so what is gone is the removed copy's
// work; reset, a discard dropped that command's work too.
func newCopyLine(ofWork, reset bool) string {
	from, lost, then := "the person's folder", " and not applied to that folder", ""
	if ofWork {
		from, lost = "the work this session first started from", ""
	}
	if reset {
		then = "The new copy was then reset too: changes made in it before that and not applied were dropped. "
	}
	return "Your working folder is a new copy, made from " + from + ". The copy earlier turns worked in was removed. " +
		"Work done in that copy" + lost + " is not in the new one, even where the conversation shows it. " + then +
		"Look at the files before you rely on them or say what is there."
}

// ToolPath is control's tool server, under a turn's API address: the API as
// agentbus MCP tools over MCP (api/mcp.go), for [agent_api] tools.
const ToolPath = "/api/v0/mcp"

// DoneGrace is how long a run waits for its child to exit after its harness
// wrote the line that ends its turn (harness.Info.DoneEnd), unless
// Config.DoneGrace says otherwise. Then what still runs of the turn is ended
// as a stop ends it, and the run ends as its harness ended it.
const DoneGrace = 10 * time.Second

// endLingering ends lt's child when it has not exited DoneGrace after its
// harness wrote the end of its turn, as a stop ends it (ending). The child's
// exit then closes the run as for any end. A stop that came first, or the child's
// own exit, leaves it alone. It is the one timer over a turn's end: Claude Code
// once waited on its own background make gate for 36 minutes after its turn's
// result, and held the workspace's lane all that time (2026-12-12).
func (e *Engine) endLingering(lt *liveTurn) {
	select {
	case <-lt.done:
		return
	case <-time.After(e.cfg.DoneGrace):
	}
	lt.begin(endLingered)
}

// OutputGrace is how long a run waits for its child's output after the child
// exits, for a process the child left behind that keeps it open, unless
// Config.OutputGrace says otherwise.
const OutputGrace = 5 * time.Second

// outputPipes are a child's stdout and stderr.
type outputPipes struct {
	outR, outW, errR, errW *os.File
}

func newOutputPipes() (*outputPipes, error) {
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return nil, err
	}
	return &outputPipes{outR, outW, errR, errW}, nil
}

func (p *outputPipes) closeWriters() { p.outW.Close(); p.errW.Close() }
func (p *outputPipes) closeReaders() { p.outR.Close(); p.errR.Close() }

// copy copies the child's stdout to stdout and its stderr to stderr. The
// function it returns waits up to grace for both to end, then closes the
// pipes, and returns once nothing more is written.
func (p *outputPipes) copy(stdout, stderr io.Writer) func(grace time.Duration) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(stdout, p.outR); done <- struct{}{} }()
	go func() { _, _ = io.Copy(stderr, p.errR); done <- struct{}{} }()
	return func(grace time.Duration) {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		for n := 0; n < 2; n++ {
			select {
			case <-done:
			case <-timer.C:
				p.closeReaders() // each copy then ends with an error
				for ; n < 2; n++ {
					<-done
				}
				return
			}
		}
		p.closeReaders()
	}
}

// RunOutputMax bounds what a run's log keeps of one child's output, and of
// the whole file across a session's turns.
const RunOutputMax = 1 << 20

// keepOutput hands one child's output to RunLog after a header line: the time
// it ended, the agent, its exit code and its arguments. args never holds the
// prompt, which is always the last argument and is left out by the caller.
func (e *Engine) keepOutput(t turn, args []string, code int, ended time.Time, out *logfile.Tail) {
	if e.cfg.RunLog == nil {
		return
	}
	quoted := make([]string, len(args))
	for i, s := range args {
		quoted[i] = strconv.Quote(s)
	}
	b, cut := out.Bytes()
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "=== %s agent=%s exit=%d args=[%s <prompt>]\n", ended.UTC().Format(time.RFC3339), t.harness, code,
		redact.Known.Hide(strings.Join(quoted, " ")))
	if cut {
		fmt.Fprintf(&buf, "(only the last %d bytes of this turn's output are kept)\n", RunOutputMax)
	}
	// Every credential this process handled is hidden: a log is a file. A
	// cut start loses its first word first, which may be the end of one.
	buf.WriteString(redact.Known.Hide(redact.CutStart(string(b), cut)))
	if len(b) > 0 && b[len(b)-1] != '\n' {
		buf.WriteByte('\n')
	}
	e.cfg.RunLog(t.session, buf.Bytes())
}

// byteCount counts the bytes written to it, from both of a child's outputs.
type byteCount struct{ n atomic.Int64 }

func (c *byteCount) Write(p []byte) (int, error) {
	c.n.Add(int64(len(p)))
	return len(p), nil
}

// MaxStdoutLine bounds one line of a child's stdout that is read for its
// session id. A longer line is skipped.
const MaxStdoutLine = 1 << 20

// idScanner reads a child's stdout a line at a time and keeps only the
// vendor's session id, as its harness reads it from each line
// (harness.Harness.ResumeID), and why the run ended in an error, from the
// last line of its harness's error end (harness.Info.ErrorEnd). It holds at
// most one line of MaxStdoutLine bytes, and nothing else.
type idScanner struct {
	harness harness.Harness
	line    []byte
	over    bool // the current line passed MaxStdoutLine
	id      string
	failed  string
	// done hears, once, that the harness wrote the line that ends its turn
	// (harness.Info.DoneEnd). Nil: nobody listens.
	done     func()
	doneOnce sync.Once
}

func (s *idScanner) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}
		if !s.over {
			if len(s.line)+len(chunk) > MaxStdoutLine {
				s.over, s.line = true, s.line[:0]
			} else {
				s.line = append(s.line, chunk...)
			}
		}
		if i < 0 {
			break
		}
		s.endLine()
		p = p[i+1:]
	}
	return n, nil
}

func (s *idScanner) endLine() {
	if !s.over && len(s.line) > 0 {
		s.id = s.harness.ResumeID(s.line, s.id)
		if end := s.harness.Info().ErrorEnd; end != nil {
			if why, ok := end.Read(s.line); ok {
				s.failed = why
			}
		}
		if s.done != nil && s.harness.Info().DoneEnd.Read(s.line) {
			s.doneOnce.Do(s.done)
		}
	}
	s.line, s.over = s.line[:0], false
}

// Failed is why the output's last error end said the run ended in an
// error, as the harness wrote it, or "". Call it after the child's output
// has ended; a last line without a newline counts.
func (s *idScanner) Failed() string {
	s.endLine()
	return s.failed
}

// ID is the session id the output named, or "". Call it after the child's
// output has ended; a last line without a newline counts.
func (s *idScanner) ID() string {
	s.endLine()
	return s.id
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func newEventID() string { return "evt_" + randomHex(8) }

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ExitCode is a child's exit code, or 128 plus the signal that ended it, as a
// shell reports it.
func ExitCode(ps *os.ProcessState, err error) int {
	if ps == nil {
		return 1
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	if code := ps.ExitCode(); code >= 0 {
		return code
	}
	if err != nil {
		return 1
	}
	return 0
}

// TurnSink passes every event on to next, first filling agent and folder on
// each turn.started from the session's latest run.started in the store.
// It keeps no state, so nothing grows with the runs, and a turn whose events
// arrive after its child exited, or after a restart, is still named. A
// session no run started has no run.started and keeps them empty; since
// 0.6.10 no model call starts a turn, so only an older record holds one.
func (e *Engine) TurnSink(next event.Sink) event.Sink { return TurnSink(e.cfg.Store, next) }

// TurnSink is the engine's TurnSink for a service that runs no turns itself,
// such as a server: the record's sessions are named the same way. Its direct
// workspaces carry no machine (this service's own), which is right for a server
// that owns no folders.
func TurnSink(st *store.Store, next event.Sink) event.Sink { return turnSink{st: st, next: next} }

// TurnSinkMachine is TurnSink that also names the machine a gateway or hook
// session's direct workspace is created on: the connector that owns this
// service's folders. machine is read lazily at the turn, because the folder
// registry opens after the sink is built; nil, or a "" result, means this
// service's own machine, as on every workspace.created. On a runner or up the
// gateway's folders are local, so its own machine is the right one for a direct
// workspace, and a multi-runner apply of it routes to the runner that holds it.
// A nil st reads nothing: a runner's store keeps no session's history past
// control's confirming it, and its turns come with their jobs.
func TurnSinkMachine(st *store.Store, next event.Sink, machine func() string) event.Sink {
	return turnSink{st: st, next: next, machine: machine}
}

type turnSink struct {
	st      *store.Store
	next    event.Sink
	machine func() string
}

// Emit implements event.Sink.
func (s turnSink) Emit(ev event.Event) {
	if ev.Kind == event.TurnStarted && ev.Session != "" && s.st != nil {
		// A failed read leaves them empty: the sink cannot return an error,
		// and the turn itself must still be stored.
		ev.Harness, ev.Folder, _ = s.st.RunOf(ev.Session)
		// A gateway or hook session (one the gateway records, not one POST
		// /api/v0/sessions opened) carries no workspace on its turn. Since
		// 0.6.10 no gateway writes a turn.started, so no such turn reaches
		// here from a model call. When one did, it was born
		// here, so its workspace is created here, direct (sandbox false), before
		// its turn is stored -- the same explicit creation an API session gets,
		// so the workspace reader never has a missing case. It carries the
		// folder's machine, the one source for where its turns run.
		//
		// But only for a session with no workspace of its own: an API or asked
		// session already has one (POST /api/v0/sessions wrote its session.created
		// naming it), and its agent's model calls reach this sink through the
		// local gateway carrying no workspace (ev.Workspace == "") -- which must
		// NOT mint a second, phantom direct workspace keyed on the session id,
		// pointing at the runner's copy path. session.created, which only an
		// explicitly created session has, is that one discriminator; a hook or
		// migrated session has none, so it still gets its direct workspace.
		if ev.Workspace == "" {
			if _, _, placed, err := s.st.SessionWorkspace(ev.Session); err == nil && !placed {
				machine := ""
				if s.machine != nil {
					machine = s.machine()
				}
				_ = s.st.EnsureDirectWorkspace(ev.Session, ev.Folder, ev.FolderRef, machine)
			}
		}
	}
	s.next.Emit(ev)
}

// wallHide are the files a walled turn of h reads nothing of: the tool's own
// login files, under the runner's real home (hostEnv) and, in a clean session
// home, that home's too (env), so a turn on a key reaches its model through
// control's stand-in only. A turn on the tool's own login (ownLogin) hides
// none of them: it uses that login, as the tool does in a terminal (design
// 5.3). AgentBus's data folder is hidden from every turn apart from this
// (Wall.Data).
func wallHide(h harness.Harness, hostEnv, env []string, ownLogin bool) []string {
	if ownLogin {
		return nil
	}
	hide := harness.LoginFiles(h, hostEnv)
	for _, f := range harness.LoginFiles(h, env) {
		if !slices.Contains(hide, f) {
			hide = append(hide, f)
		}
	}
	return hide
}

// resumeElsewhere says a turn's vendor resume may be in another home than the
// one the turn runs in. clean says the session has a clean home now, and
// personal that the runner is a personal one, where a key turn with no clean
// home runs in the real home; on a compute runner a key turn always runs in
// its clean home, made when missing. A turn on its tool's own login runs in
// the real home. lastOwn says the run that gave the resume ran on its own
// login (its run.started's own_login). A plan turn now (nowOwn) never takes
// the resume when a clean home is there, whatever lastOwn says: some turn ran
// in that home, and a session from before 0.6.11 ran its plan turns there.
func resumeElsewhere(clean, personal, nowOwn, lastOwn bool) bool {
	if nowOwn {
		// The last turn ran in a clean home when one is there, or when it
		// was a key turn of a compute runner, whose home may be gone now.
		return clean || (!personal && !lastOwn)
	}
	nowClean := clean || !personal
	lastClean := clean && !lastOwn
	return nowClean != lastClean
}

// resumeOf is the resume id a run.ended records: id, but none for a turn
// that ran in a login folder of its own (borrowsLogin), whose resume went
// with the folder.
func resumeOf(id string, login toolsFolder) string {
	if login.name != "" {
		return ""
	}
	return id
}

// toolsFolder is a turn's own folder for its tool server files
// (harness.ToolsFiler) and its argument files (harness.ArgFiler): name
// inside sub inside base, made and removed
// through an os.Root opened at sub by openSub, so no link a turn put on the
// way is followed.
type toolsFolder struct {
	base, sub, name string
	held            heldFolder // set: sub is a turn's temp folder (openUnder)
}

func (f toolsFolder) path() string { return filepath.Join(f.base, f.sub, f.name) }

// place is rel in f as a cfgPlace: opened from f's base through its checked
// sub (openSub), never by f's whole path, since f and its sub are in a
// folder the turn writes in.
func (f toolsFolder) place(rel string) cfgPlace {
	return cfgPlace{top: f.base, sub: f.sub, held: f.held, rel: filepath.Join(f.name, rel)}
}

// remove takes the folder away, through openSub, never through a link.
func (f toolsFolder) remove() {
	if f.name == "" {
		return
	}
	if r, err := openUnder(f.base, f.held, f.sub, false); err == nil {
		_ = r.RemoveAll(f.name)
		r.Close()
	}
}

// openSub opens sub, one name inside base, as an os.Root, or base itself
// when sub is empty. base is a folder no turn writes. sub is a session's
// temp folder, which its own walled turn writes in and may have swapped for
// a link: an os.Root at base would still follow a link to another session's
// folder beside it. So sub must be a folder, not a link, and the folder
// opened must be the one checked (os.SameFile), or nothing is opened. With
// create, a missing sub is made.
func openSub(base, sub string, create bool) (*os.Root, error) {
	b, err := os.OpenRoot(base)
	if err != nil || sub == "" {
		return b, err
	}
	defer b.Close()
	if sub != filepath.Base(sub) || sub == "." || sub == ".." {
		return nil, errors.New("not one folder name")
	}
	if create {
		if err := b.Mkdir(sub, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	checked, err := b.Lstat(sub)
	if err != nil {
		return nil, err
	}
	if !checked.IsDir() {
		return nil, errors.New("not a folder")
	}
	r, err := b.OpenRoot(sub)
	if err != nil {
		return nil, err
	}
	if opened, err := r.Stat("."); err != nil || !os.SameFile(checked, opened) {
		r.Close()
		return nil, errors.New("the folder changed while it was opened")
	}
	return r, nil
}

// toolsPlace is where a turn's tool server files go: a new folder in sub,
// inside base. A walled turn's is its own temp folder (base the runner's
// TurnTemps, sub the turn's folder), which every other turn's wall hides,
// later ones too (wall.Spec.Hidden). A turn with no wall gets the runner's
// ToolsFiles (Config.ToolsFiles), which every wall hides whole. The file
// holds the turn's token, so it never goes to the shared temp folder, which
// a wall does not hide.
// toolsPlace is where a turn's own folder goes: base, a folder of the
// runner's, by its path; or, with held, sub in the runner's held folder of
// turns' temp folders (openUnder), base its path only to name it.
type toolsPlace struct {
	base, sub string
	held      heldFolder
}

// newToolsFolder makes a folder of the turn's own in at, 0700, for its tool
// server files (harness.ToolsFiler) and its argument files
// (harness.ArgFiler). A walled turn can write in its temp folder, and may
// have put a link there, or put a link in its place, so every step goes
// through openSub: a link is refused, never followed (review P1,
// 2026-12-06: a folder swapped for a link to a project folder would have
// taken the file there; review P2, 2026-12-18: a link to another session's
// temp folder beside it).
func newToolsFolder(at toolsPlace) (toolsFolder, error) {
	if at.base == "" {
		return toolsFolder{}, errors.New("no folder for the turn's own files")
	}
	f := toolsFolder{base: at.base, sub: at.sub, held: at.held, name: "agentbus-tools-" + randomHex(8)}
	r, err := openUnder(f.base, f.held, f.sub, true)
	if err != nil {
		return toolsFolder{}, err
	}
	defer r.Close()
	if err := r.Mkdir(f.name, 0o700); err != nil {
		return toolsFolder{}, err
	}
	return f, nil
}

// write writes files into the folder (paths relative to it), each 0600 in
// folders of 0700, through openSub. A file that is there already is
// refused, never written through. On an error the folder is removed, so
// nothing is left behind.
func (f toolsFolder) write(files map[string][]byte) error {
	r, err := openUnder(f.base, f.held, f.sub, false)
	if err != nil {
		f.remove()
		return err
	}
	defer r.Close()
	for name, b := range files {
		p := filepath.Join(f.name, filepath.FromSlash(name))
		if err = r.MkdirAll(filepath.Dir(p), 0o700); err == nil {
			var w *os.File
			if w, err = r.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
				_, err = w.Write(b)
				if cerr := w.Close(); err == nil {
					err = cerr
				}
			}
		}
		if err != nil {
			_ = r.RemoveAll(f.name)
			return err
		}
	}
	return nil
}

// recordRefused records the writes the wall in dir refused (Config.
// WallRefused) as wall.refused of turn t. One that a harness lists as
// refused on purpose (expected) is marked, says why, and is one event for
// its listed path however many writes it stands for (count); those are not
// counted toward RefusalsKept, so a Claude turn's dozen on start leave room
// for what else it hit. Of the rest the first RefusalsKept are recorded,
// and the last event says how many refused writes were past them (more). A
// write under the shared /tmp or the system's temp folder is told where its
// turn's scratch files go instead. A report the wall marked incomplete marks
// the last event incomplete, or is one event of its own that says only that
// (incompleteText), so a refusal missed is never silent.
func (e *Engine) recordRefused(t turn, dir string, at time.Time, expected []harness.ExpectedPath) {
	if e.cfg.WallRefused == nil {
		return
	}
	match := expectedMatch(expected)
	var out []event.Event
	byExpected := map[int]int{}
	kept, more := 0, 0
	refused, incomplete := e.cfg.WallRefused(dir)
	for _, r := range refused {
		n := max(r.Count, 1)
		ref := &event.WallRefusal{Path: r.Path, Operation: r.Operation, Process: r.Process, Count: n}
		if i := match(r.Path); i >= 0 {
			if j, ok := byExpected[i]; ok {
				out[j].Refused.Count += n
				continue
			}
			byExpected[i] = len(out)
			ref.Expected = true
			out = append(out, event.Event{Refused: ref, Text: expected[i].Why})
			continue
		}
		if kept == RefusalsKept {
			more += n
			continue
		}
		kept++
		out = append(out, event.Event{Refused: ref, Text: refusedText(r.Path)})
	}
	if incomplete && len(out) == 0 {
		out = append(out, event.Event{Refused: &event.WallRefusal{}, Text: incompleteText})
	}
	for i, ev := range out {
		if ev.Refused.Count == 1 {
			ev.Refused.Count = 0
		}
		if i == len(out)-1 {
			ev.Refused.More = more
			ev.Refused.Incomplete = incomplete
		}
		ev.ID, ev.Kind, ev.Time, ev.Session, ev.Turn = newEventID(), event.WallRefused, at.UTC(), t.session, t.id
		if _, _, err := e.cfg.Store.Append(ev); err != nil {
			e.cfg.Logf("run.refused_unrecorded session=%s turn=%s reason=store", t.session, t.id)
			return
		}
	}
}

// expectedMatch says which of expected a refused write to p is, -1 for none.
// The kernel names a real path (/private/tmp for /tmp), so each root is
// matched as given and as its real path.
func expectedMatch(expected []harness.ExpectedPath) func(p string) int {
	roots := make([][]string, len(expected))
	for i, x := range expected {
		roots[i] = []string{x.Root}
		if real, err := filepath.EvalSymlinks(x.Root); err == nil && real != x.Root {
			roots[i] = append(roots[i], real)
		}
	}
	return func(p string) int {
		for i, x := range expected {
			for _, root := range roots[i] {
				if x.Match(root, p) {
					return i
				}
			}
		}
		return -1
	}
}

// incompleteText is the text of a turn's one wall.refused when its wall
// recorded no refused write but could not say it saw them all.
const incompleteText = "The wall could not read all of this turn's refused writes from the system log, so some may be missing."

// refusedText says why the wall refused a write to p, in fixed words. A
// write under the shared /tmp, or under macOS's own per-user temp folder
// (confstr's DARWIN_USER_TEMP_DIR, /private/var/folders/<x>/<id>/T, which
// macOS mktemp and xcrun use whatever TMPDIR says), is told where its
// turn's scratch files go instead.
func refusedText(p string) string {
	if inSharedTmp(p) {
		return "The wall refused a write to the shared /tmp, which is not writable: scratch files go in $TMPDIR, which is the turn's own."
	}
	if darwinUserTemp.MatchString(p) {
		return "The wall refused a write to the system's temp folder, which is not writable: scratch files go in $TMPDIR, which is the turn's own. " +
			"Give mktemp a template there: mktemp \"$TMPDIR/x.XXXXXX\"."
	}
	return "The wall refused a write outside the turn's own folders: it writes its copy, $TMPDIR, the session's cache and each agent's own state, nothing else."
}

// inSharedTmp says p is the shared /tmp or below it, as given or as the
// kernel names it.
func inSharedTmp(p string) bool {
	for _, tmp := range []string{"/tmp", "/private/tmp"} {
		if p == tmp || strings.HasPrefix(p, tmp+"/") {
			return true
		}
	}
	return false
}

// sharedTemp says p is in a temp folder every process shares, the one
// refusedText tells to use $TMPDIR instead: the shared /tmp or macOS's
// per-user temp folder.
func sharedTemp(p string) bool { return inSharedTmp(p) || darwinUserTemp.MatchString(p) }

// darwinUserTemp matches a path in macOS's per-user temp folder, as the
// kernel names it: /private/var/folders/<x>/<id>/T or below. /var is a link
// to /private/var, so /var/folders is matched too.
var darwinUserTemp = regexp.MustCompile(`^(/private)?/var/folders/[^/]+/[^/]+/T(/|$)`)

// toolsName is session's own name for the tool server: the same for each of
// its turns this engine runs (harness.ToolsNameFor).
func (e *Engine) toolsName(session string) string {
	return harness.ToolsNameFor(e.toolsKey, session)
}
