// Package runner takes jobs from the job queue and runs each one as a turn,
// through package run, in this process. It talks to the queue only through
// the runner protocol over HTTP (package jobs), the same whether the queue is
// in this process (agentbus up) or on another machine (agentbus runner).
//
// One job, one attempt, one turn: the attempt id is the turn id.
package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/staysup/agentbus/blobs"
	"github.com/staysup/agentbus/clock"
	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/folders"
	"github.com/staysup/agentbus/harness"
	"github.com/staysup/agentbus/isolation"
	"github.com/staysup/agentbus/jobs"
	"github.com/staysup/agentbus/policy"
	"github.com/staysup/agentbus/queue"
	"github.com/staysup/agentbus/redact"
	"github.com/staysup/agentbus/run"
	"github.com/staysup/agentbus/settings"
	"github.com/staysup/agentbus/store"
	"github.com/staysup/agentbus/wall"
	"github.com/staysup/agentbus/workspace"
)

// Config is what a runner needs.
type Config struct {
	Queue string // the queue's service, such as http://127.0.0.1:8787
	// EnrollToken adds the runner when StateFile holds no identity control
	// accepts. Empty: a machine signed in by agentbus login, which has none.
	EnrollToken string
	Name        string
	Labels      []string
	// Version is this runner's release, such as 0.6.0 ("dev" for a build from
	// a clone). The runner refuses to start against a control whose release is
	// older, so control is upgraded first. Empty, or either side not a release,
	// skips the check.
	Version string

	// Engine starts and stops the turns, and Store is the record it writes:
	// a turn's end and its reply are read from it.
	Engine *run.Engine
	Store  *store.Store

	// Workdir holds the isolated copies this runner makes, one per session,
	// each named after its session (package isolation).
	Workdir string
	// Settings are the policy a turn runs under. Nil: the defaults.
	Settings settings.Store
	// StateFile keeps the runner's id and token across restarts, so a
	// session's later jobs still find the runner that holds its worktree.
	// Empty enrolls a new runner on every start.
	StateFile string

	// Folders are this machine's folders, and FolderSide what reads and
	// writes them (package connector): the runner reports them, a job that
	// names their machine comes to this runner only, and it does that
	// job's folder work itself, the copy (by clone or overlay, reading base
	// content through Lender) and the apply. Both or neither; nil: a runner
	// with no folders, which takes only jobs that name no machine.
	FolderSide FolderSide
	Folders    *folders.Registry
	Lender     isolation.Lender
	// Blobs reads blobs for a copy's base content: the runner's own store
	// with the control plane's behind it, or in agentbus up the control
	// plane's own. BlobSink is the control plane's store, where a
	// turn's changeset and the files it names go. Nil: a runner without
	// them can only use the local fast path, and records no changeset.
	Blobs    isolation.BlobSource
	BlobSink blobs.Sink
	// LookPath and Environ are how the runner probes its harnesses for its
	// report (caps.go). Nil LookPath probes nothing.
	LookPath func(string) (string, error)
	Environ  func() []string
	// Wall probes the wall this runner can put around a turn (package wall),
	// after each harness probe; its report goes with the capabilities. Nil
	// reports no wall, so control sends this runner no walled job.
	Wall func(context.Context) wall.Result

	// Forward sends each turn's record to the control plane while the turn
	// runs (POST /api/v0/runner/attempts/{id}/record and /calls): a runner of a
	// server, whose Store is its own. Its agents then call control's API,
	// at Queue, with the turn token control minted. In agentbus up Store is
	// the control plane's and nothing is sent; its agents get control's
	// token too, as NoSecrets says.
	Forward bool
	// NoSecrets: this runner holds no credential. Its agents' model calls
	// carry the turn's stand-in (jobs.AttemptStarted.StandIn), never its
	// token, and control's gateway adds the real credential
	// (jobs/relay.go): on a runner of a server, and in
	// agentbus up, whose gateways add it in the same process. A turn
	// whose agent control has no credential for is refused before it starts
	// (jobs.AttemptStarted.Signin).
	NoSecrets bool

	// Retire, when it closes, makes the runner take no more jobs: Run returns
	// once the jobs it runs have ended on their own and been finished. The
	// built-in runner of agentbus up retires when up is started from another
	// build, so the next runner is the new one (cmd/agentbus/builtin.go).
	// When Retire is set, Enroll also stops when control does not answer its
	// identity check or first report after a restart, since up may be gone
	// (waitDown).
	Retire <-chan struct{}

	// Storage is the runner's own folder, which it walks and reports by
	// kind with its disk's free space (storage.go). Nil reports none.
	Storage *Storage

	// Finishes is the folder where a turn's end waits until control has it
	// (pending.go). Empty keeps none.
	Finishes string
	// Outbox is the folder where each attempt's place in its record waits
	// until control holds it all (outbox.go). Empty keeps none: the record
	// then goes while the attempt runs, and with its end, only.
	Outbox string
	// Settled says no call of a turn is still being recorded on this
	// runner's gateways (gateway.Settle with no wait). Nil: always.
	Settled func(session, turn string) bool

	// StartHold, for tests only, holds a taken turn before its start until
	// something is at this path, or the runner stops
	// (AGENTBUS_TEST_START_HOLD).
	StartHold string
	// SetupHold, for tests only, holds a turn control started, before its
	// setup (its copy, its history), until something is at this path, or the
	// runner stops (AGENTBUS_TEST_SETUP_HOLD).
	SetupHold string
	// ProbeHold, for tests only, holds each CLI probe's beat, after its rows
	// are the runner's own and before the probe loop beats, until something
	// is at this path, or the runner stops (AGENTBUS_TEST_PROBE_HOLD). The
	// wall loop and the folder jobs beat in that moment as they would in a
	// real race with the probe's beat.
	ProbeHold string
	// HoldCopy, for tests only (AGENTBUS_TEST_HOLD_COPY=1): a copy made file
	// by file waits after its first file until its turn is stopped or this
	// runner stops (isolation.Request.HoldCopy).
	HoldCopy bool

	// StopWait bounds how long a runner waits for a stopped turn to end
	// before it lets go of the job. Zero means one minute.
	StopWait time.Duration
	// LimitAfter times a turn's time limit (queue.Spec.TimeLimit): the
	// channel it returns fires when the limit of d has run out. nil is the
	// machine's clock. A test hands its own clock.
	LimitAfter func(d time.Duration) <-chan time.Time
	HTTP       *http.Client
	Logf       func(format string, args ...any)
}

// ReasonRunnerStopped: the runner was shut down while the job ran, and
// stopped its turn.
const ReasonRunnerStopped = "runner_stopped"

// Runner is one enrolled runner.
type Runner struct {
	cfg Config
	// ctlProto is the runner protocol control said it speaks (its register
	// and heartbeat answers): 0 for a control that says none.
	ctlProto atomic.Int32
	// hist reads the sessions' history (history.go); nil reads this runner's
	// store.
	hist *History
	// removals counts the turns removed from the store, and swept is the
	// count a sweep that ended had seen when it began: a sweep is due while
	// they differ (trim.go). A count, not a yes or no, so a sweep that ends
	// after a newer removal leaves that removal's sweep due.
	removals, swept atomic.Int64
	id, token       string
	heartbeat       time.Duration
	lease           time.Duration
	cleanMu         sync.Mutex      // one workspace removal at a time
	cleaned         map[string]bool // sessions this process already cleaned, under cleanMu
	// openMu holds one *sync.Mutex per workspace id, so two first turns of one
	// workspace (two sessions a caller started at once) do not open the same
	// copy on disk concurrently: the first makes it, the rest load it.
	openMu sync.Map
	// copies holds, by workspace, the attempts in each copy's line, oldest
	// first (holdCopy), under copiesMu.
	copiesMu sync.Mutex
	copies   map[workspace.CopyKey][]*copyHolder
	// agentUse is the turns running in each agent's own home, and homesMu is
	// held for reading while the homes are probed and for writing while one
	// is removed (removals.go).
	agentUse agentUse
	homesMu  sync.RWMutex
	down     retry // the take loops' wait while control does not answer
	// entries are the outbox entries' locks and paces, by attempt
	// (entryOf).
	entriesMu sync.Mutex
	entries   map[string]*outEntry
	// answers counts the replies control itself sent to this runner's calls
	// (client, await.go): a wait for control reads from it whether control is
	// here while one call does not get through.
	answers atomic.Uint64
	// batch is the most bytes a record batch holds (batchCap): learned from
	// a proxy's 413s, halved on each and grown back after a run that went
	// through (blobs.Limit, the same rule as the packs').
	batch      blobs.Limit
	clientOnce sync.Once
	counted    *http.Client
	// clock, for tests only: the waits between tries of a wait for control
	// (await). Nil is the machine's.
	clock func(time.Duration) <-chan time.Time
	// probed is the last probe's harnesses, under probeMu: every report
	// sends it (caps.go). probes counts the probes that set it, so a beat
	// knows whether control has had the latest (sentProbe).
	probeMu sync.Mutex
	probed  []harness.Report
	probes  int64
	// walled is the last wall probe, under probeMu: nil before the first.
	walled *wall.Result
	// homeLogins is the last probe of agents' homes, under probeMu
	// (homelogins.go): nil before the first. homeProbes counts those probes,
	// so a beat knows whether control has had the latest (sentHomeProbe).
	homeLogins []queue.HomeLogin
	homeProbes int64
	// storage is the last walk of the runner's folder, under probeMu: nil
	// before the first (storage.go). meter is that walk's state.
	storage *queue.StorageReport
	meter   meter
	// disk is what the storage loop keeps of the disk across walks: what it
	// cleared and the state it logged last (disk.go). Only that loop uses it.
	disk diskBook
	// privateOnce logs once that a file's own bytes could not be read
	// (private_darwin.go).
	privateOnce sync.Once
	// plansRead is each plan reading the probe loop last stamped, by
	// harness, account and window (stampPlans). Only the probe loop uses it.
	plansRead map[planKey]harness.PlanReading
	// The report's state, under beatMu (caps.go): gen is the report
	// generation, sentKey the report control last took and sentAt when, ask
	// that control wants the whole report with the next beat, and sentProbe
	// the probe (probes) whose rows control last took in a beat.
	gen       int64
	sentKey   string
	sentAt    time.Time
	ask       bool
	sentProbe int64
	// sentHomeProbe is the probe of agents' homes (homeProbes) whose rows
	// control last took in a beat.
	sentHomeProbe int64
	// probeEvery is the probe interval control gave, in nanoseconds; kick
	// asks the probe loop to probe at once (probeNow).
	probeEvery atomic.Int64
	kick       chan struct{}
	// homeKick asks the probe of agents' homes to probe at once.
	homeKick chan struct{}
	// busy counts the jobs this runner runs now (Busy), and agents the
	// agents it runs now (Agents): a job's agent ends before its end is sent.
	busy, agents atomic.Int32
	// names are the saved agents' names control gave with the latest turn's
	// start (jobs.AttemptStarted.AgentNames), under namesMu (AgentName).
	namesMu sync.Mutex
	names   map[string]string
	// beatMu keeps one report in flight at a time (beat).
	beatMu sync.Mutex
	// attempts are the running attempts by their turn, under attemptsMu, so the
	// gateway's hold can find the attempt a held reply's turn runs in and poll
	// its decision (decide.go). A turn runs one attempt at a time.
	attemptsMu sync.Mutex
	attempts   map[string]*attempt
}

// state is what StateFile keeps.
type state struct {
	Runner      string `json:"runner"`
	Token       string `json:"token"`
	HeartbeatMS int64  `json:"heartbeat_ms"`
	LeaseMS     int64  `json:"lease_ms"`
}

// ErrNotSignedIn: the runner has no enrollment token (only the built-in
// runner of agentbus up has one), and control does not accept the identity
// agentbus login saved (refused, removed, or another control), or there is
// none.
var ErrNotSignedIn = errors.New("this machine has not joined this control, or control no longer accepts it: run agentbus join with control's address")

// Enroll adds the runner to the control plane: with the identity saved in
// StateFile (by an earlier enroll, or by agentbus login) when control still
// accepts it, else with the enrollment token. Without one it answers
// ErrNotSignedIn.
func Enroll(ctx context.Context, cfg Config) (*Runner, error) {
	if cfg.StopWait == 0 {
		cfg.StopWait = time.Minute
	}
	switch {
	case cfg.Engine == nil || cfg.Store == nil:
		return nil, errors.New("runner: an engine and its store are required")
	case (cfg.FolderSide == nil) != (cfg.Folders == nil):
		return nil, errors.New("runner: a runner's folders need their folder side, and the reverse")
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: jobs.MaxWait + 15*time.Second}
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Labels == nil {
		cfg.Labels = []string{"agentbus"}
	}
	// One client for every call to control, with the long poll's limit. A
	// call that renews a lease runs out sooner, at a third of the lease
	// (attempt.post), and is sent again. Until 2026-12-20 calls other than
	// take ran out at 10 s (a guess), and a restart's first call that did
	// stopped the runner.
	fresh := func() *Runner {
		return &Runner{cfg: cfg, kick: make(chan struct{}, 1), homeKick: make(chan struct{}, 1), meter: meter{kick: make(chan struct{}, 1)}}
	}
	r := fresh()
	// A saved identity is used again when the control plane still knows it.
	// A restart waits for control as the take loops do (r.down): a call it
	// did not answer, answered 5xx or answered 2xx with a reply that could
	// not be read, is tried again until ctx ends, so a
	// control that is slow or away when the runner starts stops nothing.
	// up's built-in runner stops at status 0 instead (waitDown).
	if st, ok := loadState(cfg.StateFile); ok {
		var rn jobs.RunnerBeatReply
		var status int
		for {
			// Generation 0 names no report: the identity check alone. Control
			// answers the generation it holds, which this process counts on from.
			var err error
			status, err = call(ctx, r.client(), cfg.Queue+"/api/v0/runner/heartbeat", st.Token,
				jobs.RunnerBeat{Labels: cfg.Labels, Protocol: jobs.ProtocolVersion}, &rn)
			// A status control answered stands even when its body could not
			// be read, but a 2xx that could not be used is no answer.
			if status != 0 && status < 500 && (err == nil || status/100 != 2) {
				break
			}
			if !r.waitDown(ctx, status) {
				if err == nil {
					err = fmt.Errorf("runner: the saved runner's heartbeat answered %d", status)
				}
				return nil, err
			}
		}
		r.down.answered()
		if status == http.StatusOK {
			// A saved identity, from a restart or agentbus login, checks control
			// the same way a fresh enrol does: its reply carries the version.
			if refuseControl(rn.ControlVersion, cfg.Version) {
				return nil, oldControlErr(rn.ControlVersion, cfg.Version)
			}
			r.id, r.token = st.Runner, st.Token
			r.ctlProto.Store(int32(rn.Protocol))
			r.heartbeat, r.lease = time.Duration(st.HeartbeatMS)*time.Millisecond, time.Duration(st.LeaseMS)*time.Millisecond
			r.gen = rn.Generation
			r.setInterval(rn.ProbeMS)
			// What control holds is the last process's report. This one has
			// probed nothing yet, so before it takes any work it replaces it
			// with what it knows now: no wall, so control hands it no walled
			// turn before its own wall probe, as a fresh enroll does (found in
			// review 2026-12-02: a restart kept the old wall report, and a
			// Copy turn taken at once failed with no probe yet).
			// A report control did not answer, or answered 5xx, is sent again,
			// as the identity check is, until ctx ends (2026-12-20: one failed
			// report stopped the restarted runner), and so is a 409 or a 2xx
			// whose body could not be read (beat). A 401 or 404 (the identity
			// replaced since the check) falls back as the check's does, and
			// any other answer, a clean 204 too, is the error.
			for {
				ok, st := r.beat(ctx)
				if ok {
					r.down.answered()
					return r, nil
				}
				if st != 0 && st < 500 {
					status = st
					break
				}
				if !r.waitDown(ctx, st) {
					return nil, errors.New("runner: control did not take this runner's first report")
				}
			}
			if status != http.StatusUnauthorized && status != http.StatusNotFound {
				return nil, fmt.Errorf("runner: the saved runner's first report answered %d", status)
			}
			r = fresh() // nothing of the saved identity goes on
		}
		if status != http.StatusUnauthorized && status != http.StatusNotFound {
			return nil, fmt.Errorf("runner: the saved runner's heartbeat answered %d", status)
		}
	}
	if cfg.EnrollToken == "" {
		// Signed in by agentbus login, which saved the identity: there is
		// no enrollment token to fall back on.
		return nil, ErrNotSignedIn
	}
	var e jobs.Enrolled
	status, err := call(ctx, r.client(), cfg.Queue+"/api/v0/runner/register", cfg.EnrollToken,
		jobs.EnrollRequest{Name: cfg.Name, Labels: cfg.Labels, Protocol: jobs.ProtocolVersion,
			Capabilities: r.caps(nil, nil)}, &e)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, fmt.Errorf("runner: enroll answered %d", status)
	}
	// Upgrade control first: a runner refuses a control older than itself,
	// learned from the enroll reply. Such control reads the old record shape
	// this runner no longer writes (a review's verdict, a delivered reply) and
	// offers routes this runner's instructions no longer name, so it would
	// quietly lose work. A newer control, or an older runner on it, is fine.
	if refuseControl(e.ControlVersion, cfg.Version) {
		return nil, oldControlErr(e.ControlVersion, cfg.Version)
	}
	r.id, r.token = e.Runner.ID, e.Token
	r.ctlProto.Store(int32(e.Protocol))
	r.heartbeat, r.lease = time.Duration(e.Heartbeat)*time.Millisecond, time.Duration(e.Lease)*time.Millisecond
	r.setInterval(e.ProbeMS)
	if cfg.StateFile != "" {
		if err := saveState(cfg.StateFile, state{e.Runner.ID, e.Token, e.Heartbeat, e.Lease}); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// refuseControl says whether a runner of version mine refuses to start against
// a control whose reply carried controlVersion. A runner that is not a release
// (a dev build) never refuses. A release runner refuses a control that is an
// older release, and one that sent no version at all -- control before 0.6,
// which added the field -- since that is older than any 0.6 release.
func refuseControl(controlVersion, mine string) bool {
	if _, ok := parseRelease(mine); !ok {
		return false
	}
	return controlVersion == "" || controlOlder(controlVersion, mine)
}

// oldControlErr is the plain line a refused runner stops with.
func oldControlErr(controlVersion, mine string) error {
	had := controlVersion
	if had == "" {
		had = "a release before 0.6 (it does not report its version)"
	}
	return fmt.Errorf("control is %s, this runner is %s: upgrade control first", had, mine)
}

// controlOlder is true only when both are releases (major.minor.patch) and
// control is below mine. A "dev" or otherwise unparsable version is never
// older, so a developer's own builds are not blocked.
func controlOlder(control, mine string) bool {
	c, ok1 := parseRelease(control)
	m, ok2 := parseRelease(mine)
	if !ok1 || !ok2 {
		return false
	}
	for i := range c {
		if c[i] != m[i] {
			return c[i] < m[i]
		}
	}
	return false
}

// parseRelease reads major.minor.patch, dropping any -pre or +build suffix.
func parseRelease(v string) ([3]int, bool) {
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

// ErrIdentityThere: SaveIdentity found an identity saved in its place.
var ErrIdentityThere = errors.New("runner: a runner's identity is already saved there")

// SaveIdentity keeps a runner's identity in path, the runner's StateFile, as
// Enroll reads it: what agentbus login does once the person approved the
// machine. It never replaces one already there (ErrIdentityThere), so of two
// logins on one data folder the first to be approved keeps it. Whole or not
// at all: written aside, then linked into place.
func SaveIdentity(path string, rn queue.Runner, token string, heartbeatMS, leaseMS int64) error {
	b, _ := json.Marshal(state{rn.ID, token, heartbeatMS, leaseMS})
	tmp := path + "." + queue.NewID("") + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return errors.New("runner: the state file could not be written")
	}
	defer os.Remove(tmp)
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrIdentityThere
		}
		return errors.New("runner: the state file could not be written")
	}
	return nil
}

// SavedID is the runner id in the identity file at path, or "". It reads
// the id alone, never the token.
func SavedID(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var st struct {
		Runner string `json:"runner"`
	}
	if json.Unmarshal(b, &st) != nil {
		return ""
	}
	return st.Runner
}

// SavedIdentity is the runner id and token in the identity file at path,
// as Enroll reads them, for agentbus login on the same machine, which reads
// a saved agent with the runner's own token. ok is false when path holds
// none Enroll would try.
func SavedIdentity(path string) (id, token string, ok bool) {
	st, ok := loadState(path)
	return st.Runner, st.Token, ok
}

// HasIdentity says path holds a runner's identity Enroll would try.
func HasIdentity(path string) bool {
	_, ok := loadState(path)
	return ok
}

func loadState(path string) (state, bool) {
	var st state
	if path == "" {
		return st, false
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		return st, false
	}
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &st) != nil || st.Runner == "" || st.Token == "" {
		return st, false
	}
	return st, true
}

// saveState writes the state file with mode 0600, by rename, so a crash
// never leaves half a file.
func saveState(path string, st state) error {
	b, _ := json.Marshal(st)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return errors.New("runner: the state file could not be written")
	}
	if err := os.Rename(tmp, path); err != nil {
		return errors.New("runner: the state file could not be written")
	}
	return nil
}

// ID is the runner's id.
func (r *Runner) ID() string { return r.id }

// Token is the runner's own token, for the settings it reads from the server
// (settings.Remote). It is never logged.
func (r *Runner) Token() string { return r.token }

// Run takes and runs jobs until ctx ends: in each turn lane (queue.Lane),
// one take at a time, running every job it gets beside the others, since
// control counts the lane's places (the delegated limit; interactive work is
// not counted); and, with its folders, as many as queue.FolderCapacity folder
// jobs besides, so an apply never waits behind running turns. A job still
// running then has its turn stopped and is finished as failed with reason
// runner_stopped. A runner that retires (Config.Retire) takes no more jobs and
// returns once its running jobs end on their own.
func (r *Runner) Run(ctx context.Context) {
	// What a runner here left mounted, if it did not stop cleanly, is
	// unmounted first; each session mounts its copy again when it next
	// runs. Every mount goes when this runner stops.
	r.unmount("start")
	defer r.unmount("stop")
	// What a close could not remove waits, with no record, out of every
	// copy's way (isolation/remove.go).
	r.reclaimDisk(ctx, candidate{kind: kindRetired, why: whyStart})
	// The copies a job ran in when a runner here stopped age from this
	// start, settled before any take loop can start a job (lifecycle.go).
	r.settleInterrupted()
	// The reports go on while any job runs, and stop with the take loops:
	// when ctx ends, or once a retiring runner's last job ended.
	reportCtx, stopReports := context.WithCancel(ctx)
	var reports sync.WaitGroup
	reports.Add(1)
	go r.report(reportCtx, &reports)
	// The process sweep from the record: at start, then every SweepEvery
	// (procsweep.go).
	reports.Add(1)
	go func() {
		defer reports.Done()
		r.sweepLoop(reportCtx)
	}()
	// The walk of the runner's own folder, for the report's storage
	// (storage.go): at start, after each job, and once an interval.
	reports.Add(1)
	go func() {
		defer reports.Done()
		r.storageLoop(reportCtx)
	}()
	defer reports.Wait()
	defer stopReports()
	var wg sync.WaitGroup
	// What a runner before protocol 15 left in this store that control
	// holds goes, beside the jobs, never before them (trim.go).
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.trim(ctx)
	}()
	// The ends a runner before this one could not send (pending.go), and
	// what control lacks of every attempt's record (outbox.go).
	r.sendKept(ctx, &wg)
	r.sendOutbox(ctx, &wg)
	for _, lane := range []queue.Lane{queue.LaneInteractive, queue.LaneDelegated} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.loop(ctx, lane, func(j queue.Job, a queue.Attempt) {
				wg.Add(1)
				r.busy.Add(1)
				go func() {
					defer wg.Done()
					defer r.busy.Add(-1)
					r.work(ctx, j, a)
				}()
			})
		}()
	}
	if r.cfg.FolderSide != nil {
		for range queue.FolderCapacity {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r.loop(ctx, queue.LaneFolders, func(j queue.Job, a queue.Attempt) {
					r.busy.Add(1)
					defer r.busy.Add(-1)
					r.work(ctx, j, a)
				})
			}()
		}
	}
	wg.Wait()
}

// unmount unmounts every overlay copy in the runner's workdir. A copy's
// files stay where they are.
func (r *Runner) unmount(when string) {
	for _, wd := range r.workdirs() {
		n, err := isolation.Unmount(wd)
		if n > 0 {
			r.cfg.Logf("isolation.unmounted n=%d when=%s", n, when)
		}
		if err != nil {
			r.cfg.Logf("isolation.unmount_failed when=%s error=%q", when, err.Error())
		}
	}
}

// workdirs are the folders this runner's copies may be in: Workdir, in the
// runner's own folder. Copies earlier builds made elsewhere are not read.
func (r *Runner) workdirs() []string {
	if r.cfg.Workdir == "" {
		return nil
	}
	return []string{r.cfg.Workdir}
}

// loadIn loads the space load finds in the first of the runner's workdirs
// that holds it. When none does, it is ErrNoSpace only if no workdir holds
// it at all: a record found in any of them that cannot be read, or a copy
// made before 0.6.11 (isolation.ErrOldGit), is that error, never "no
// copy". A path outside one workdir says nothing of the others, so it never
// hides such an error.
func (r *Runner) loadIn(load func(workdir string) (*isolation.Space, error)) (*isolation.Space, error) {
	out := isolation.ErrNoSpace
	for _, wd := range r.workdirs() {
		s, err := load(wd)
		switch {
		case err == nil:
			return s, nil
		case errors.Is(err, isolation.ErrNoSpace):
		case errors.Is(err, isolation.ErrOutside):
			if errors.Is(out, isolation.ErrNoSpace) {
				out = err
			}
		default:
			if errors.Is(out, isolation.ErrNoSpace) || errors.Is(out, isolation.ErrOutside) {
				out = err
			}
		}
	}
	return nil, out
}

// AgentName is a saved agent's name by its id, as control named it with the
// latest turn's start; "" when it named none.
func (r *Runner) AgentName(id string) string {
	r.namesMu.Lock()
	defer r.namesMu.Unlock()
	return r.names[id]
}

// leaving says the runner retires (Config.Retire).
func (r *Runner) leaving() bool {
	select {
	case <-r.cfg.Retire:
		return true
	default:
		return false
	}
}

// Agents is how many agents the runner runs now.
func (r *Runner) Agents() int { return int(r.agents.Load()) }

// Busy is how many jobs the runner runs now.
func (r *Runner) Busy() int { return int(r.busy.Load()) }

// Away is how long control has not answered the runner: zero while its takes,
// heartbeats or finishes are answered.
func (r *Runner) Away() time.Duration { return r.down.away(time.Now()) }

// loop takes the jobs of lane, one take at a time, until ctx ends or the
// runner retires (Config.Retire), and hands each to do: a folder loop runs it
// before its next take, a turn lane's runs it beside the others.
// A job taken runs to its end either way; only ctx stops it.
func (r *Runner) loop(ctx context.Context, lane queue.Lane, do func(queue.Job, queue.Attempt)) {
	takeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if r.cfg.Retire != nil {
		go func() {
			select {
			case <-r.cfg.Retire:
				cancel()
			case <-takeCtx.Done():
			}
		}()
	}
	// failed: the last take got no answer it could use. The next asks
	// control to answer at once, so the loop hears control is back the
	// moment it is, not a long poll later (answered, below).
	failed := false
	for takeCtx.Err() == nil {
		var t jobs.TakenWork
		wait := jobs.MaxWait.Milliseconds()
		if failed {
			wait = 0
		}
		status, err := call(takeCtx, r.client(), r.cfg.Queue+"/api/v0/runner/take", r.token,
			jobs.TakeRequest{WaitMS: wait, Protocol: jobs.ProtocolVersion, Lane: lane}, &t)
		failed = takeCtx.Err() == nil && (err != nil || (status != http.StatusOK && status != http.StatusNoContent))
		switch {
		case takeCtx.Err() != nil:
			// A job control handed out as the take was given up is taken
			// with no runner: its lease runs out and it is queued again.
			return
		case err != nil || (status != http.StatusOK && status != http.StatusNoContent):
			wait, grew := r.down.failed(time.Now())
			if grew {
				r.cfg.Logf("%s", retryLine(r.cfg.Queue, "a take", status, wait))
			}
			sleep(takeCtx, wait)
			continue
		case r.down.answered():
			r.cfg.Logf("control at %s answers again", r.cfg.Queue)
			// A report control did not take while it was away (a beat
			// failed: r.ask, or a probe not yet sent) goes now, on the take
			// loops' own wait, not at the next probe an interval later; a
			// beat with nothing owed sends nothing (beat). One loop sees
			// the answer (answered resets the wait), so one beat goes.
			// (2026-12-23: a new runner whose first report met a stopped
			// control was routed no turn for a minute after it was back.)
			// On a goroutine of its own: the job this take returned starts
			// now, its lease running, whatever the beat waits on (Fable
			// 2026-12-23). Beats are one at a time (beatMu), and one sent
			// as the runner stops ends with ctx.
			go r.beat(ctx)
		}
		switch {
		case status == http.StatusNoContent:
			continue
		case t.Cleanup != nil:
			r.clean(ctx, *t.Cleanup)
			continue
		case t.Job == nil || t.Attempt == nil:
			continue
		}
		do(*t.Job, *t.Attempt)
	}
}

// clean removes a closed session's copy or worktree, if this runner made it,
// and tells the control plane. A folder the job named is never removed. A
// removal that fails is reported with its reason, and the copy stays.
func (r *Runner) clean(ctx context.Context, w queue.Workspace) {
	r.cleanMu.Lock()
	defer r.cleanMu.Unlock()
	// Every worker's take can hand out the same cleanup before the first
	// one reports it; the others then have nothing to do.
	if r.cleaned[w.Session] {
		sleep(ctx, 200*time.Millisecond)
		return
	}
	msg := ""
	key := workspace.KeyOf("", w.Session)
	// Only under the copy's lock: a copy a job holds or waits for is left
	// whole, with its home and its record of use, and nothing is reported,
	// so control hands the cleanup out again once the copy is free.
	release, held := r.tryHoldCopy(key)
	if !held {
		r.cfg.Logf("session %s: its cleanup waits, a job of its copy runs or waits", w.Session)
		return
	}
	defer release()
	if w.Kind == queue.WorkspaceWorktree || w.Kind == queue.WorkspaceCopy {
		if err := r.remove(w, key); err != nil {
			msg = "the " + w.Kind + " could not be removed: " + err.Error()
		} else {
			r.forgetUsed(key)
		}
	}
	// The session's own home stays: only an archive takes it (removals.go).
	status, err := call(context.WithoutCancel(ctx), r.client(), r.cfg.Queue+"/api/v0/runner/removed", r.token,
		jobs.RemovedReport{Session: w.Session, Error: msg}, nil)
	r.cfg.Logf("session %s closed: workspace %s %s (control plane %d, %v)", w.Session, w.Kind, w.Space+w.Folder, status, err)
	// The report's storage shows the close (storage.go).
	r.meter.jobEnded(touch{names: []string{stateName, w.Session}, copy: key})
	if err == nil && (status == http.StatusNoContent || status == http.StatusNotFound) {
		if r.cleaned == nil {
			r.cleaned = map[string]bool{}
		}
		r.cleaned[w.Session] = true
	}
}

// remove removes the copy or worktree of w through its isolation backend. A
// worktree made before the backends kept a record has none, and is removed
// as a worktree.
//
// A copy whose record is there but cannot be read is never removed: it may
// hold work, and nothing says what it is. remove then answers
// isolation.ErrSpaceUnread and leaves the copy and its record as they are.
//
// First, every process that carries the workspace's tag is stopped: turns
// tag theirs with the copy's key (its workspace), never its space id. A
// close waits behind the workspace's turns and commands, so what still runs
// there is left over.
func (r *Runner) remove(w queue.Workspace, key workspace.CopyKey) error {
	r.sweepWorkspace(key.String())
	var roots []string
	if st := r.cfg.Storage; st != nil {
		roots = st.TempRoots
	}
	s, err := r.loadSpace(w)
	switch {
	case err == nil:
		// The record's own key names the temps (isolation maps a space id
		// to it once, as it reads the record).
		s.TempRoots = roots
		return isolation.Close(s)
	case errors.Is(err, isolation.ErrSpaceUnread):
		r.logUnread(w.Space, "the close")
		return err
	case w.Kind == queue.WorkspaceWorktree:
		return isolation.RemoveWorktree(r.cfg.Workdir, w.Repo, w.Folder)
	case w.Space != "":
		// A copy with no record: an Open stopped part way, or a close that
		// stopped after the record went. What is in its place goes now, so the
		// workspace never reads closed with files still there.
		for _, wd := range r.workdirs() {
			if err := isolation.RemoveLeft(wd, w.Space); err != nil {
				return err
			}
		}
		return isolation.ClearKeyTemps(roots, key)
	}
	return nil
}

// attempt is one attempt in progress: its events not yet sent, and what its
// heartbeats have heard.
type attempt struct {
	r   *Runner
	job queue.Job
	a   queue.Attempt
	// run is the runner's context the attempt works under (work): what a
	// call that waits for control (History.read) stops waiting with. Nil
	// for an attempt no work holds (entryAttempt, a kept end).
	run context.Context
	// copyHeld is the attempt's place in its copy's line once holdCopy gave
	// it one: the job's end writes the copy's record of use only while it
	// is still first there (endJob). Never passed to the funnel.
	copyHeld *copyHolder
	// ran says the job's session has run a model turn before, as control's
	// record reads it at the turn's start: the turn continues it.
	ran bool
	// finishing: the attempt's finish has begun, so it reads no more of its
	// session's history for any turn (attemptOf).
	finishing atomic.Bool

	mu      sync.Mutex
	next    int64 // the next event's sequence number
	pending []queue.AttemptEvent

	// wallNoSockets is the shape of the turn's wall, from the one reading
	// of the probe that allowed the turn (wallReading).
	wallNoSockets bool

	cancel, stale chan struct{} // closed when a heartbeat hears it
	// signin is control's word that the turn's agent can get no
	// credential from it now (jobs.AttemptStarted.Signin).
	signin string
	// settings are the rules control took for the turn when the attempt
	// started, or rulesErr why it has none (jobs.AttemptStarted).
	settings              *settings.RunnerSettings
	rulesErr              *settings.Error
	agent                 *jobs.TurnAgent // the turn's saved agent (jobs.AttemptStarted.Agent)
	cancelOnce, staleOnce sync.Once
	// notes are the notes of the turn's session control has sent and the
	// turn has not been given yet; given, those it was given (notes.go).
	notes []queue.Note
	given map[int64]queue.Note
	// confirmed: the notes of given a call carried that the vendor
	// accepted, which the finish names (givenNotes).
	confirmed map[int64]bool
	// The asks of the turn's agent for its copy to take in the folder that
	// control sent (updAsks) and the runner answered (updDone), the base
	// control named for a first merge, and the last id of a note the runner
	// gave itself (turnupdate.go). What a merge did is never kept here: it
	// is in the copy's private git, and read from there.
	updAsks, updDone int
	updBase          string
	local            int64
	// keptShown are the kept contents (keptKey) a note or an answer showed
	// whole: a later update_files answer gives every other. Lost with the
	// runner, which then gives them again: never one not shown.
	keptShown map[string]bool

	// The workspace, once known: its folder, and for a session's first job
	// the workspace to record. In an isolated session, space is its copy and
	// start the checkpoint the turn starts from. A folder used as it is
	// (Direct) has no space: AgentBus keeps no record of what its turns
	// change. session is the turn's session once it started. ref is the
	// folder reference of a session's first job, for the record.
	folder string
	ref    string
	ws     *queue.Workspace
	space  *isolation.Space
	// running is the turn's copy once its child has started, for the
	// checkpoints control asks of it while it runs (checkpointsAsked). Nil
	// before, and for a turn in a folder as it is.
	running atomic.Pointer[isolation.Space]
	start   string
	session string

	// endChanges is what the job changed in its copy, worked out once at its
	// end (localChanges); endOK says the copy could be read.
	endChanges *workspace.Changes
	endOK      bool

	agentOn bool // counted in Agents (agentStarted), under mu

	refusedSends int  // control refused the turn's changes (addChanges)
	spaceLost    bool // a kept end's copy is gone (sendOne)

	// token is the attempt's turn token, minted by control (jobs.AttemptStarted),
	// and standIn its agent's model credential, minted with it. Whether the
	// turn runs on its tool's own login is a.OwnLogin, as control's start
	// pinned it: set under mu, as the gateway reads it. ownClosed: the
	// agent has ended, so no call of the turn goes to the vendor on its own
	// login any more (CloseOwnLogin).
	token, standIn string
	ownClosed      bool
	// outbox: the attempt's record goes through the outbox (outbox.go), and
	// forward keeps its cursor on disk; outSession is the session its
	// record was last sent in.
	outbox     bool
	outSession string
	// refused: control's last answer to a batch of the record refused it;
	// fived: it answered with a 5xx. fives is how many outbox passes in a
	// row got a 5xx for the same batch, kept on disk with the entry, and
	// outOpened when the attempt entered the outbox (outbox.go).
	refused, fived bool
	fives          int
	// heard is the last record batch's verdict (send, await.go), which a
	// wait for control reads (flushSession). unreached: a final send's wait
	// ended with control here and the batch not getting through (send);
	// deliver lets the finish go on it, the record staying in the outbox.
	heard     verdict
	unreached bool
	// tooLarge: a proxy before control refused one item of the record
	// alone as larger than its body limit (send); flushTooLarge: a flush of
	// the session's earlier turns failed on it (flushSession), so the turn
	// fails with FlushTooLarge.
	tooLarge, flushTooLarge bool
	// noRoom: control had no room for an event of the record sent in parts
	// (sendEvent); flushNoRoom: a flush failed on it, so the turn fails with
	// FlushNoRoom.
	noRoom, flushNoRoom bool
	// changesUnsent: the turn's changes did not get through to control's
	// store while control answered the runner's other calls (deliver).
	changesUnsent bool
	outOpened     time.Time
	// sent is what of the turn's record control holds (record.go).
	fwdMu sync.Mutex
	sent  sent
}

func (at *attempt) path(op string) string {
	return at.r.cfg.Queue + "/api/v0/runner/attempts/" + at.a.ID + "/" + op
}

// maxRefusedSends is how many times control may refuse a turn's changes
// before the turn ends failed without them. A send control did not answer is
// tried for as long as the finish is.
const maxRefusedSends = 5

// ReasonChangesNotKept: the turn's changes could not be put in control's
// store, so nothing could apply them, and the turn ended failed.
const ReasonChangesNotKept = "changes_not_kept"

// notKept makes a finish that would say finished say failed, with why its
// changes are not in control's store: a turn never ends finished unless
// control holds its changeset.
func notKept(f *queue.Finish, why string) {
	failNotKept(f, "The turn's changes could not be sent to control ("+why+"), so they cannot be applied; send the turn again.")
}

// endNotRead is the plain reason a turn's end checkpoint failed for: fixed
// wording, as the checkpoint's own error can name a path.
const endNotRead = "The turn's changes could not be recorded: a file or a folder in its copy could not be read at the end of the turn. They are still in the copy, so do not close it; make what the turn locked readable, then send a turn again."

// failNotKept makes a finish that would say finished say failed, as changes
// not kept, with message as its error.
func failNotKept(f *queue.Finish, message string) {
	if f.Status != queue.Finished {
		return
	}
	res, _ := queue.ReadResult(f.Result)
	res.State = "failed"
	res.Error = message
	f.Status, f.Reason, f.Result = queue.Failed, ReasonChangesNotKept, mustJSON(res)
}

// localError is a failure of the runner's own disk, not of control: sending
// again does not help.
type localError struct{ err error }

func (e *localError) Error() string { return e.err.Error() }
func (e *localError) Unwrap() error { return e.err }

func localErr(err error) error { return &localError{err} }

// copyHolder is one attempt in a copy's line (holdCopy): its job's kind, and
// a channel closed when it lets go.
type copyHolder struct {
	kind string
	done chan struct{}
}

// waitsFor is the one rule of who goes ahead of whom in a copy. Every attempt
// waits for every earlier attempt in its copy, a turn or command control
// declared lost whose process has not stopped yet among them. There is one
// exception, and only one: a turn (the person's or delegated) passes an
// earlier command (run_command), as control lets a turn run beside one
// (queue: a command stands in the workspace's lane as delegated work). A
// command, a discard, an update, a close, a put-away, and any kind added
// later wait for everything earlier.
func (h *copyHolder) waitsFor(earlier *copyHolder) bool {
	if h.kind == queue.KindTurn && earlier.kind == queue.KindExec {
		return false
	}
	return true
}

// holdCopy puts at in its copy's line, waits for every earlier attempt there
// that it waits for (copyHolder.waitsFor), and holds its place until release.
// It says false, holding nothing, when control answered that at is no longer
// current, or ctx ended, while it waited: an attempt control decided lost may
// still run here until this runner hears of it (lease.go). A job with no copy
// of its own (a folder's, a home's) holds nothing.
func (r *Runner) holdCopy(ctx context.Context, at *attempt) (release func(), ok bool) {
	switch at.job.Kind {
	case queue.KindApply, queue.KindPreview, queue.KindFolder, queue.KindHome, queue.KindProcesses, queue.KindRemove:
		// A removal takes the line itself, once it is reclaimDisk's
		// (reclaimRecorded).
		return func() {}, true
	}
	key := copyKeyOf(at.job)
	if key.IsZero() {
		return func() {}, true
	}
	me, ahead := r.joinLine(key, at.job.Kind)
	at.copyHeld = me
	if len(ahead) > 0 {
		r.cfg.Logf("job %s attempt %d: waits for %d attempt(s) before it in its copy", at.job.ID, at.a.Number, len(ahead))
	}
	return r.waitLine(ctx, key, me, ahead, at.stale)
}

// waitForCopy takes a place in the line of the copy key that waits for
// everything before it, and that everything after waits for, until release. It
// says false, holding nothing, when stale closed or ctx ended first.
func (r *Runner) waitForCopy(ctx context.Context, key workspace.CopyKey, stale <-chan struct{}) (release func(), ok bool) {
	me, ahead := r.joinLine(key, holdClear)
	return r.waitLine(ctx, key, me, ahead, stale)
}

// joinLine puts an attempt of kind at the end of the line of the copy key, and
// answers its place and the places it waits for (waitsFor).
func (r *Runner) joinLine(key workspace.CopyKey, kind string) (me *copyHolder, ahead []*copyHolder) {
	me = &copyHolder{kind: kind, done: make(chan struct{})}
	r.copiesMu.Lock()
	defer r.copiesMu.Unlock()
	if r.copies == nil {
		r.copies = map[workspace.CopyKey][]*copyHolder{}
	}
	for _, h := range r.copies[key] {
		if me.waitsFor(h) {
			ahead = append(ahead, h)
		}
	}
	r.copies[key] = append(r.copies[key], me)
	return me, ahead
}

// waitLine waits until every place of ahead has let go of the copy key.
func (r *Runner) waitLine(ctx context.Context, key workspace.CopyKey, me *copyHolder, ahead []*copyHolder, stale <-chan struct{}) (release func(), ok bool) {
	release = func() { r.leaveCopy(key, me) }
	for _, h := range ahead {
		select {
		case <-h.done:
		case <-stale:
			release()
			return nil, false
		case <-ctx.Done():
			release()
			return nil, false
		}
	}
	return release, true
}

// leaveCopy takes me out of the line of the copy key, and lets go of every
// attempt that waits for it.
func (r *Runner) leaveCopy(key workspace.CopyKey, me *copyHolder) {
	r.copiesMu.Lock()
	line := r.copies[key]
	for i, h := range line {
		if h == me {
			line = append(line[:i:i], line[i+1:]...)
			break
		}
	}
	if len(line) == 0 {
		delete(r.copies, key)
	} else {
		r.copies[key] = line
	}
	r.copiesMu.Unlock()
	close(me.done)
}

// holdClear is the kind of a place in a copy's line that clears its cache and
// temps (disk.go): every attempt that comes after it waits for it.
const holdClear = "\x00clear"

// holds says h is first in copy key's line now: the copy's job lock.
func (r *Runner) holds(key workspace.CopyKey, h *copyHolder) bool {
	r.copiesMu.Lock()
	defer r.copiesMu.Unlock()
	hs := r.copies[key]
	return len(hs) > 0 && hs[0] == h
}

// tryHoldCopy takes the place in the line of the copy key only when the line
// is empty, so no attempt runs or waits there, and never waits: it says
// false, holding nothing, when the line holds anyone. Every attempt that
// comes for the copy while it is held waits until release (waitsFor).
func (r *Runner) tryHoldCopy(key workspace.CopyKey) (release func(), ok bool) {
	r.copiesMu.Lock()
	defer r.copiesMu.Unlock()
	if len(r.copies[key]) > 0 {
		return nil, false
	}
	if r.copies == nil {
		r.copies = map[workspace.CopyKey][]*copyHolder{}
	}
	me := &copyHolder{kind: holdClear, done: make(chan struct{})}
	r.copies[key] = []*copyHolder{me}
	return func() { r.leaveCopy(key, me) }, true
}

// agentStarted counts the attempt as an agent of its runner (Agents), until
// agentEnded.
func (at *attempt) agentStarted() {
	at.mu.Lock()
	defer at.mu.Unlock()
	if !at.agentOn {
		at.agentOn = true
		at.r.agents.Add(1)
	}
}

// agentEnded stops counting the attempt as an agent of its runner, if it
// was.
func (at *attempt) agentEnded() {
	at.mu.Lock()
	defer at.mu.Unlock()
	if at.agentOn {
		at.agentOn = false
		at.r.agents.Add(-1)
	}
}

// post calls the attempt's op on control.
func (at *attempt) post(ctx context.Context, op string, body, out, errOut any) (int, error) {
	if c, ok := body.(jobs.AttemptCall); ok {
		c.Protocol = jobs.ProtocolVersion
		body = c
	}
	renews := op == "heartbeat" || op == "start"
	call := context.WithoutCancel(ctx)
	if renews {
		// A call that renews the lease runs out at a third of it, so a reply
		// held up leaves time to send it again (its loop does) before the
		// lease ends: the client's own limit is the long poll's, past a lease.
		var cancel context.CancelFunc
		call, cancel = context.WithTimeout(call, at.r.renewWithin())
		defer cancel()
	}
	status, err := callErr(call, at.r.client(), at.path(op), at.r.token, body, out, errOut)
	if err == nil && status == http.StatusOK && renews {
		at.r.down.heard()
	}
	return status, err
}

// renewWithin is how long a call that renews a lease may take: a third of
// the lease control handed out, or of jobs.Lease before it did.
func (r *Runner) renewWithin() time.Duration {
	if r.lease > 0 {
		return r.lease / 3
	}
	return jobs.Lease / 3
}

// gone says control answered that the attempt is no longer current: control
// decided its end (lease.go), so nothing of it is this runner's to send.
func (at *attempt) gone() bool {
	select {
	case <-at.stale:
		return true
	default:
		return false
	}
}

func (at *attempt) event(kind string, data any) {
	b, _ := json.Marshal(data)
	at.mu.Lock()
	defer at.mu.Unlock()
	at.pending = append(at.pending, queue.AttemptEvent{Seq: at.next, Time: time.Now().UTC(), Kind: kind, Data: b})
	at.next++
}

// flush sends the pending events, at most jobs.MaxBatch at a time. A batch
// the control plane already holds, in part or whole, is stored once. A batch
// that fails stays pending for the next flush. It says whether control
// answered: false only while it is out of reach or answers 5xx.
func (at *attempt) flush(ctx context.Context) bool {
	for {
		at.mu.Lock()
		n := min(len(at.pending), jobs.MaxBatch)
		batch := append([]queue.AttemptEvent(nil), at.pending[:n]...)
		at.mu.Unlock()
		if n == 0 {
			return true
		}
		var ack jobs.EventBatchAck
		status, err := at.post(ctx, "events",
			jobs.EventBatch{Number: at.a.Number, Offset: batch[0].Seq, Events: batch}, &ack, nil)
		if err != nil || status >= 500 {
			return false
		}
		if status != http.StatusOK {
			return true // refused: the finish says why
		}
		at.mu.Lock()
		at.pending = at.pending[n:]
		at.mu.Unlock()
	}
}

func (at *attempt) lastSeq() int64 {
	at.mu.Lock()
	defer at.mu.Unlock()
	return at.next - 1
}

// finish ends the attempt. The turn's end is kept on disk first (pending.go),
// and taken off once control has it, so a runner that leaves before control
// is back leaves it to the next runner of this machine. Each step waits for
// control while the attempt is live (await, forEnd): a heartbeat
// that control answers, so the changes go to its blob store, then the
// attempt's events, the turn's record and the finish itself, each safe to send
// again. Once the attempt is gone (control said it is not current, or its
// lease ran out) control ends it, and nothing is kept.
func (at *attempt) finish(ctx context.Context, f queue.Finish) {
	// From its finish on, control may hand the session's next turn out, so
	// this attempt serves no more history reads (history.go, attemptOf):
	// they go through the next turn's own attempt.
	at.finishing.Store(true)
	// A turn that ended failed is when a login most often went away: the
	// report says so at once, not at the next interval.
	if f.Status == queue.Failed {
		at.r.probeNow()
	}
	// Its agent, if any, has ended: a runner may leave while the end is
	// sent, which waits for control and is kept on disk meanwhile.
	at.agentEnded()
	at.localChanges()
	// The notes the turn was given go with its end, so control ends their
	// messages' queued jobs before the lane frees (queue/notes.go). Its
	// calls have settled by now: each was answered, or handed its notes
	// back (gateway Rewrite.Replied, 0 when the agent closed the call).
	if at.job.Kind == queue.KindTurn {
		f.Notes = at.givenNotes()
	}
	at.r.keep(at, f)
	if at.deliver(ctx, f) || at.gone() {
		at.r.unkeep(at)
	}
}

// deliver sends the attempt's end to control, and says whether control has it.
//
// Each step waits for control by the runner's one rule (await, forEnd): for
// as long as control is away, and until the attempt is no longer control's.
// When control is here and one step does not get through (await.go), that
// step ends with what the runner knows, so a turn's end is never held for
// ever by one call while its heartbeats keep its lease. The heartbeat and
// the finish, which carry the outcome, are tried for at least the attempt's
// lease first (forOutcome):
//   - the heartbeat, or the finish itself: deliver ends with the end kept on
//     disk (pending.go). The attempt's heartbeats stop with its work, so
//     control ends it by its lease (runner_lost), as for a runner it lost:
//     the finish is the one word the runner has for control, and none of it
//     gets through. Nothing runs twice, and the record already sent stands.
//   - the changes to control's blob store: the end goes with them not kept,
//     as when control refuses them (notKept).
//   - the attempt's events: the finish goes, and control notes the events it
//     lacks (ExpectedSeq above LastSeq).
//   - the turn's record: the finish goes, the record stays in the outbox for
//     the drain, and control closes the run whose end it did not get
//     (jobs.closeOpenRuns), as when it refuses the record.
func (at *attempt) deliver(run context.Context, f queue.Finish) bool {
	ctx := context.WithoutCancel(run)
	waitAs := func(kind waitKind, try func() verdict) awaitEnd {
		return at.await(run, kind, func(context.Context) verdict { return try() })
	}
	wait := func(try func() verdict) awaitEnd { return waitAs(forEnd, try) }
	answeredIf := func(ok bool) verdict {
		if ok {
			return heard
		}
		return noAnswer
	}
	if end := waitAs(forOutcome, func() verdict {
		status, err := at.post(ctx, "heartbeat", jobs.AttemptCall{Number: at.a.Number}, &jobs.AttemptBeat{}, nil)
		return verdictOf(status, err)
	}); end != awaitHeard {
		at.endUnreached(end, "its heartbeat")
		return false
	}
	// The changes go to control's blob store, again while control is away:
	// a turn's end never reaches control without them.
	base := f
	switch wait(func() verdict { f = base; return answeredIf(at.addChanges(ctx, &f)) }) {
	case awaitHeard:
	case awaitUnreached:
		at.r.cfg.Logf("job %s: control answers this runner, but the turn's changes do not get through to its store", at.job.ID)
		f, at.changesUnsent = base, true
		at.addChanges(ctx, &f)
	default:
		return false
	}
	if end := wait(func() verdict { return answeredIf(at.flush(ctx)) }); end == awaitUnreached {
		at.r.cfg.Logf("job %s: control answers this runner, but the attempt's events do not get through; its finish goes without them", at.job.ID)
	} else if end != awaitHeard {
		return false
	}
	// The turn's record goes before its finish, and a finish never goes
	// without control's answer to it while control is away: with none, the
	// end stays kept on disk for the next runner (pending.go), which sends the
	// record again from the turn's start. A batch control refused is its
	// answer: the finish goes, and control closes the run it did not get
	// (jobs.closeOpenRuns); and so does a batch that does not get through
	// while control is here (send: at.unreached), its record kept in the
	// outbox.
	at.mu.Lock()
	at.unreached = false
	at.mu.Unlock()
	if _, answered := at.forward(run, at.sessionOf(f), true); !answered {
		at.mu.Lock()
		unreached := at.unreached
		at.mu.Unlock()
		if !unreached {
			return false
		}
	}
	f.LastSeq = at.lastSeq()
	// The finish goes whole, and small when it does not get through
	// (smallFinish): at once on a proxy's 413, which never gets better, or
	// once the whole one ended unreached.
	body, small := f, false
	shrink := func(why string) {
		small, body = true, smallFinish(f)
		at.r.cfg.Logf("job %s: the turn's finish %s; it goes with its changes cut down (smallFinish)", at.job.ID, why)
	}
	try := func() verdict {
		var j queue.Job
		status, err := at.post(ctx, "finish", jobs.Finishing(at.a.Number, body), &j, nil)
		if errors.Is(err, errTooLarge) && !small {
			shrink("is too big for the way to control (a proxy answered 413)")
		}
		v := verdictOf(status, err)
		switch {
		case v == heard && status == http.StatusOK:
			at.r.down.heard()
			at.r.cfg.Logf("job %s attempt %d %s %s", at.job.ID, at.a.Number, f.Status, f.Reason)
		case v == heard:
			at.r.cfg.Logf("job %s finish refused: %d", at.job.ID, status)
		}
		return v
	}
	end := waitAs(forOutcome, try)
	if (end == awaitUnreached || end == awaitUnusable) && !small {
		shrink("does not get through while control answers this runner")
		end = wait(try)
	}
	if end != awaitHeard {
		at.endUnreached(end, "its finish")
		return false
	}
	return true
}

// smallFinishBody bounds the finish sent when the whole one does not get
// through (deliver): well under a proxy's usual body limit (nginx's default
// is 1 MB), while a whole finish may hold up to the protocol's MaxBody.
const smallFinishBody = 256 << 10

// smallFinish is f with what is large in its result cut down by the
// changes' own Fit (the files' content, then their diffs, then files from
// the end of the list), each marked as left out: ContentLeftOut, DiffsCut,
// Truncated. The changeset it names is whole in control's blob store, so an
// apply reads every change; the turn's own reply is in the record, never in
// the finish. An apply's or a preview's result is cut the same way.
//
// It is another finish than f, so control takes only one of the two: an
// attempt keeps the first finish it accepted, and answers a different one
// with a conflict (queue.ErrFinishConflict, 409) and changes nothing. A
// small finish after a whole one that arrived, its answer lost, is refused
// so, and the whole one stands.
func smallFinish(f queue.Finish) queue.Finish {
	res, err := queue.ReadResult(f.Result) // a copy of its own: nothing of f is changed
	if err != nil {
		return f
	}
	c, a, p := res.Changes, res.Apply, res.Preview
	res.Changes, res.Apply, res.Preview = nil, nil, nil
	f.Result = mustJSON(res)
	room := smallFinishBody - len(mustJSON(jobs.Finishing(0, f))) - finishMargin
	switch {
	case c != nil:
		c.Fit(room)
		res.Changes = c
	case a != nil:
		a.Fit(room)
		res.Apply = a
	case p != nil:
		p.Fit(room)
		res.Preview = p
	}
	f.Result = mustJSON(res)
	return f
}

// endUnreached logs a turn's end that does not get through to control while
// control answers the runner's other calls (deliver): what, such as "its
// finish", is the step. Any other end of the wait logs nothing here.
func (at *attempt) endUnreached(end awaitEnd, what string) {
	if end == awaitUnreached || end == awaitUnusable {
		at.r.cfg.Logf("job %s: control answers this runner, but %s does not get through; the end is kept, and control ends the attempt when its lease runs out", at.job.ID, what)
	}
}

// changesUnsent is why a turn's changes are not kept when they do not get
// through to control's store while control answers the runner (deliver).
const changesUnsent = "the turn's changes did not get through to control's store"

// MaxRecordBatch bounds the event bytes of one record batch, under the
// protocol's body limit.
const MaxRecordBatch = jobs.MaxBody * 3 / 4

// batchCap is the most bytes a record batch of this runner holds now:
// MaxRecordBatch, or less once a proxy refused a batch as too large
// (shrinkBatch).
func (r *Runner) batchCap() int { return int(r.batch.Cap(MaxRecordBatch)) }

// batchWent notes a record batch control took: after a run of them the
// size learned grows back (blobs.Limit.Went).
func (r *Runner) batchWent(size int) { r.batch.Went(MaxRecordBatch, int64(size)) }

// shrinkBatch halves the batch size after a proxy refused a batch of size
// bytes as too large (an unmarked 413): the same items go again in batches
// of at most half of it, down to one item each (send, attach). The size
// grows back after a run of batches that went through (blobs.Limit); a
// runner that starts learns it again, one refusal per halving.
func (r *Runner) shrinkBatch(size int) {
	if half, smaller := r.batch.Refused(int64(size)); smaller {
		r.cfg.Logf("runner.record_too_large bytes=%d: a proxy before control refused a record batch as too large; batches now hold at most %d bytes", size, half)
	}
}

// addChanges puts what the job changed in its copy into f's result, and for
// a session's first job the session and its workspace, so the session's
// later jobs come to this runner. A turn in a folder used as it is (Direct)
// records no changes: they went straight into the folder.
func (at *attempt) addChanges(ctx context.Context, f *queue.Finish) (answered bool) {
	defer at.claim(f)
	if at.space == nil {
		if at.spaceLost {
			notKept(f, "its copy is gone")
		}
		return true
	}
	at.localChanges()
	c, ok := *at.endChanges, at.endOK
	if !ok && at.job.Kind == queue.KindTurn {
		// The copy could not be recorded at the end: the turn's work is in
		// it but in no checkpoint, so the record says so, never an empty
		// diff a person might take as nothing done.
		failNotKept(f, endNotRead)
	}
	res, _ := queue.ReadResult(f.Result)
	// What the copy holds now goes to the control plane's store, so an
	// apply reads it there, not from this runner. A turn never ends finished
	// unless control holds its changeset: a send that fails is tried again,
	// as the finish is, and a turn whose changes cannot be sent ends failed.
	if at.job.Kind == queue.KindTurn && at.r.cfg.BlobSink != nil {
		h, err := "", errors.New("the copy could not be read")
		var ups []queue.UpdateResult
		if ok {
			// The merges the turn's agent asked for ride on its end, read
			// from the copy's private git. They are the baseline the turn's
			// changes are applied against, so a turn never ends finished
			// unless control holds them too: a send that fails is tried
			// again or ends the turn failed, exactly as its changes' does.
			if h, err = at.r.publish(ctx, at.space, c.To); err == nil {
				ups, err = at.publishUpdates(ctx, c.From, c.To)
			}
		}
		var local *localError
		switch {
		case !ok:
			// Not read at the end: failed above, with its own reason.
		case err == nil:
			res.Changeset, res.Updates = h, ups
		case at.changesUnsent:
			// Control answers this runner, and its store does not take them
			// (deliver): the end goes with them not kept.
			notKept(f, changesUnsent)
			res, _ = queue.ReadResult(f.Result)
		case errors.Is(err, blobs.ErrUnreachable):
			return false // control did not answer, or not whole (deliver)
		case !errors.As(err, &local):
			// Control answered, and refused: tried again a few times, then
			// the turn ends failed.
			if at.refusedSends++; at.refusedSends < maxRefusedSends {
				at.r.cfg.Logf("job %s: control refused the turn's changes (%s); trying again", at.job.ID, err)
				return false
			}
			fallthrough
		default:
			at.r.cfg.Logf("job %s: the turn's changes could not be put in control's store: %s", at.job.ID, err)
			notKept(f, err.Error())
			res, _ = queue.ReadResult(f.Result)
		}
	}
	res.Folder, res.Changes = "", nil
	// The whole finish must fit the runner protocol's body limit, so the changes get
	// what the rest leaves, less a margin for the fields added after this.
	f.Result = mustJSON(res)
	c.Fit(jobs.MaxBody - len(mustJSON(f)) - finishMargin)
	res.Changes = &c
	f.Result = mustJSON(res)
	at.event("workspace.changes", map[string]any{"count": c.Count, "kind": c.Kind})
	return true
}

// localChanges works out, once, what the job changed in its copy: on this
// machine only, so before anything waits for control.
func (at *attempt) localChanges() {
	if at.space == nil || at.endChanges != nil {
		return
	}
	c, ok := at.changes()
	if !ok {
		c = workspace.Changes{Kind: workspace.KindSnapshot, Files: []workspace.Change{}, Error: "the workspace could not be read at the end"}
	}
	at.endChanges, at.endOK = &c, ok
}

// claim names, for a turn that started, its session and the workspace it ran
// in, so the session's later jobs come to this runner.
func (at *attempt) claim(f *queue.Finish) {
	if at.ws != nil && at.session != "" && at.job.Kind == queue.KindTurn {
		f.Session, f.Workspace = at.session, at.ws
	}
}

// changes is what the job changed: from the turn's start checkpoint to a
// checkpoint taken now, named by the turn, in the session's copy. It is the
// same diff GET /turns/{id}/diff shows.
func (at *attempt) changes() (workspace.Changes, bool) {
	s := at.space
	b, ok := isolation.Get(s.Backend)
	if !ok {
		return workspace.Changes{}, false
	}
	// The agent has ended: an update it asked for and has not had is made
	// now, and one whose write stopped part way is finished, so the end
	// checkpoint never holds half a merge.
	at.updateAtEnd()
	if _, err := isolation.FinishUpdates(s); err != nil {
		at.r.cfg.Logf("job %s: an update left part way could not be finished: %s", at.job.ID, err)
		return workspace.Changes{}, false
	}
	end, err := b.Checkpoint(s, at.job.Turn)
	if err != nil {
		at.r.cfg.Logf("job %s: the end checkpoint failed: %s", at.job.ID, err)
		return workspace.Changes{}, false
	}
	// Without the merges its agent asked for (turnupdate.go).
	c, err := at.ownChanges(b, end.Name)
	return c, err == nil
}

// heartbeats tells control the attempt runs, every heartbeat interval until
// done closes, on its own goroutine, so a slow framework call never holds one
// up. It closes cancel when the control plane asks the job to stop, and stale
// when control answers that the attempt is no longer current: control's
// decision, the only one that ends an attempt here (lease.go).
func (at *attempt) heartbeats(ctx context.Context, done <-chan struct{}) {
	t := time.NewTicker(at.r.heartbeat)
	defer t.Stop()
	// A checkpoint control asks for is taken off this loop (takeCheckpoint),
	// so a slow one never holds up a heartbeat or a cancel. taking are the
	// asks being taken or answered and not yet sent; results brings each
	// answer, which goes out with a heartbeat sent at once, and again with the
	// next one if that heartbeat fails.
	taking := map[string]bool{}
	results := make(chan queue.CheckpointTaken)
	var answers []queue.CheckpointTaken
	for {
		select {
		case <-done:
			return
		case <-at.stale:
			return
		case <-t.C:
		case a := <-results:
			answers = append(answers, a)
		}
		var b jobs.AttemptBeat
		var e jobs.JobError
		status, err := at.post(ctx, "heartbeat", jobs.AttemptCall{Number: at.a.Number, Checkpoints: answers}, &b, &e)
		switch {
		case err == nil && status == http.StatusOK:
			// Control holds the answers sent: it asks for those no more.
			for _, a := range answers {
				delete(taking, a.ID)
			}
			answers = nil
			for _, ask := range b.Checkpoints {
				if !taking[ask.ID] && at.takeCheckpoint(ask, results, done) {
					taking[ask.ID] = true
				}
			}
			if b.Cancel {
				at.cancelOnce.Do(func() { close(at.cancel) })
			}
			at.heardNotes(b.Notes)
			at.heardUpdate(b.Update)
		case err == nil && (e.Stale || status == http.StatusNotFound):
			at.staleOnce.Do(func() { close(at.stale) })
			return
		}
	}
}

// takeCheckpoint records the running turn's copy for a fork control asked
// for (queue/checkpoints.go, isolation.Freeze) on a goroutine of its own, and
// sends how it went to results. Before the turn's child starts it takes none
// and answers false, so the ask comes again on a later heartbeat and the
// answer is never of a copy the turn has not begun in.
func (at *attempt) takeCheckpoint(ask queue.CheckpointAsk, results chan<- queue.CheckpointTaken, done <-chan struct{}) bool {
	s := at.running.Load()
	if s == nil {
		return false
	}
	go func() {
		out := queue.CheckpointTaken{ID: ask.ID}
		if name, err := freeze(s, ask.Name); err != nil {
			at.r.cfg.Logf("job %s: the checkpoint control asked for could not be taken: %s", at.job.ID, err)
			out.Error = checkpointFailed
		} else {
			out.Checkpoint = name
		}
		select {
		case results <- out:
		case <-done:
		case <-at.stale:
		}
	}()
	return true
}

// checkpointFailed: the copy could not be recorded when control asked.
const checkpointFailed = "the turn's copy could not be recorded"

// holdUntil waits until something is at path, or ctx ends: a test hook's
// hold (StartHold, ProbeHold), which the test lets go by writing the file.
func holdUntil(ctx context.Context, path string) {
	for {
		if _, err := os.Lstat(path); err == nil || ctx.Err() != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *Runner) work(ctx context.Context, job queue.Job, a queue.Attempt) {
	at := &attempt{r: r, job: job, a: a, next: 1, run: ctx,
		cancel: make(chan struct{}), stale: make(chan struct{})}
	if r.cfg.StartHold != "" && job.Kind == queue.KindTurn {
		// Test only (AGENTBUS_TEST_START_HOLD): the moment between a turn's
		// take and its start, held open until the test lets it go, so it can
		// stop control in it.
		r.cfg.Logf("test.start_hold job=%s", job.ID)
		holdUntil(ctx, r.cfg.StartHold)
	}
	// start is safe to send again: a lost reply is retried until control
	// answers, by the runner's one rule (await.go). A stale answer means the
	// job is no longer ours. A runner that stops or leaves drops a start it
	// could not send: nothing was spent, and control queues the job again
	// when it starts (queue.RenewLeases), or when its lease runs out, as it
	// does for a start that does not get through while control answers the
	// runner's other calls. (Review t_fe36d3855a58fd0f P1: a stopped runner's
	// start loop must end, never spin.)
	var st jobs.AttemptStarted
	starting, stopStarting := context.WithCancel(ctx)
	go func() {
		select {
		case <-r.cfg.Retire:
		case <-starting.Done():
		}
		stopStarting()
	}()
	var status int
	startEnd := at.await(starting, forStart, func(context.Context) verdict {
		var err error
		var e jobs.JobError
		status, err = at.post(ctx, "start", jobs.AttemptCall{Number: a.Number}, &st, &e)
		return verdictOf(status, err)
	})
	stopStarting()
	if startEnd != awaitHeard || status != http.StatusOK {
		r.cfg.Logf("job %s start failed: %d", job.ID, status)
		return
	}
	at.mu.Lock()
	at.token, at.standIn, at.signin, at.a.OwnLogin = st.Token, st.StandIn, st.Signin, st.Attempt.OwnLogin
	// Which login, as control decided and pinned it (Attempt.HomeLogin):
	// the runner applies it, never decides it (request).
	at.a.HomeLogin = st.Attempt.HomeLogin
	at.settings = st.Settings
	at.agent = st.Agent
	if st.AgentNames != nil {
		r.namesMu.Lock()
		r.names = st.AgentNames
		r.namesMu.Unlock()
	}
	if st.RulesRefused != nil {
		at.rulesErr = st.RulesRefused.Err()
	}
	at.mu.Unlock()
	at.heardNotes(st.Notes)
	// What the job may change in the runner's folder is measured on every
	// walk while it runs, and once more after (storage.go).
	touched := touchOf(job)
	r.beginJob(job, touched)
	// The job's end runs once: under its copy's lock when it held one
	// (deferred again below, so it runs before the lock's release), or here
	// when it never did.
	var endOnce sync.Once
	end := func() { endOnce.Do(func() { r.endJob(job, at.copyHeld, touched) }) }
	defer end()
	done := make(chan struct{})
	defer close(done)
	go at.heartbeats(ctx, done)
	// From its start on control the attempt counts as an agent of this
	// runner (Agents) until its agent ended, or never started: its setup and
	// the turn's start sent to control's record (Request.Recorded) come
	// before the agent, and a runner that left then would drop the turn.
	at.agentStarted()
	defer at.agentEnded()

	// The attempt is current on control now: the gateway's hold can find it by
	// turn and poll its decision while it holds an Ask (decide.go).
	r.registerAttempt(at)
	defer r.unregisterAttempt(at)
	// In the outbox before anything of the turn is recorded: a runner
	// stopped from here on leaves its record to the next one (outbox.go).
	if why := r.openOutbox(at); why != "" {
		at.finish(ctx, queue.Finish{Status: queue.Failed, Reason: why})
		return
	}
	defer r.historyDone(at)
	defer r.endOutbox(context.WithoutCancel(ctx), at)

	at.event("attempt.started", map[string]any{"runner": r.id})
	// Its place in its copy's line (holdCopy): an attempt control decided
	// lost may still run here until this runner hears of it (lease.go), and
	// what must not overlap it waits.
	release, ok := r.holdCopy(ctx, at)
	if !ok {
		return // control ended it while it waited, or the runner stops
	}
	defer release()
	defer end() // the record of use is written while the copy is held
	if st.Cancel {
		at.finish(ctx, queue.Finish{Status: queue.Cancelled})
		return
	}
	r.useFolders(job)
	switch {
	case job.Kind == queue.KindApply || job.Kind == queue.KindPreview || job.Kind == queue.KindFolder:
		at.finish(ctx, r.folderWork(ctx, at))
		return
	case job.Kind == queue.KindDiscard:
		at.finish(ctx, r.discardWork(at))
		return
	case job.Kind == queue.KindClose || job.Kind == queue.KindPutAway:
		// A put-away control let go is a close: the copy goes, the record stays.
		at.finish(ctx, r.closeWork(at))
		return
	case job.Kind == queue.KindUpdate:
		at.finish(ctx, r.updateWork(ctx, at))
		return
	case job.Kind == queue.KindHome:
		at.finish(ctx, r.homeWork(at))
		return
	case job.Kind == queue.KindProcesses:
		at.finish(ctx, r.processesWork(at))
		return
	case job.Kind == queue.KindRemove:
		if f, ok := r.removeWork(ctx, at); ok {
			at.finish(ctx, f)
		}
		return
	case job.Kind == queue.KindExec:
		if f, ok := r.execWork(ctx, at); ok {
			at.finish(ctx, f)
		}
		return
	case job.Kind != queue.KindTurn:
		// A kind this runner does not run, such as a command job (the
		// person's "!" in 0.4, retired) a control made before.
		at.finish(ctx, queue.Finish{Status: queue.Failed, Reason: queue.ReasonSetup,
			Result: mustJSON(queue.Result{Refused: fmt.Sprintf("this runner does not run jobs of kind %q", job.Kind), Status: http.StatusBadRequest})})
		return
	}
	// Its place in the record's order, kept before it uses its home and copy,
	// and its use of its agent's own home: a removal reads both (removals.go).
	if err := r.markRan(job); err != nil {
		at.finish(ctx, queue.Finish{Status: queue.Failed, Reason: queue.ReasonSetup,
			Result: mustJSON(queue.Result{Refused: notMarked, Status: http.StatusInternalServerError})})
		return
	}
	if ag := job.Spec.AgentID; ag != "" && job.Spec.AgentHome == queue.HomeAgent {
		if !r.agentUse.use(ctx, at.stale, ag) {
			return // control ended it while it waited, or the runner stops
		}
		defer r.agentUse.leave(ag)
	}
	// A turn control stamped for a wall this runner cannot build is refused
	// before its copy is made. This only refuses: whether the turn runs in a
	// wall, and in which shape, is read once its workspace is known (below).
	if w := wallOf(job); w != "" {
		if msg, _ := r.wallReading(w); msg != "" {
			at.finish(ctx, queue.Finish{Status: queue.Failed, Reason: queue.ReasonSetup,
				Result: mustJSON(queue.Result{Refused: msg, Status: http.StatusServiceUnavailable})})
			return
		}
	}
	if r.cfg.SetupHold != "" {
		// Test only (AGENTBUS_TEST_SETUP_HOLD): the moment between a turn's
		// start on control and its setup, held open until the test lets it
		// go, so it can stop control in it.
		r.cfg.Logf("test.setup_hold job=%s", job.ID)
		holdUntil(ctx, r.cfg.SetupHold)
	}
	// The copy is made under the attempt's own context: a cancel, a stale
	// attempt or the runner stopping ends it there, as it ends a running
	// turn in follow (#95).
	pctx, stopPrep := attemptContext(ctx, at)
	refused := r.prepare(pctx, at)
	stopPrep()
	if refused != nil && r.setupStopped(ctx, at) {
		return
	}
	if refused != nil {
		// prepare may have loaded the copy (at.space/at.ws) before a later step
		// refused -- loadSpace succeeds, then checkpointStart fails (an overlay
		// remount after a restart, unreadable checkpoints). A refused setup starts
		// no turn, so clear them: addChanges must record nothing for a turn that
		// never started, no turn.changed for a copy it did not touch.
		at.space, at.ws = nil, nil
		at.finish(ctx, queue.Finish{Status: queue.Failed, Reason: queue.ReasonSetup, Result: mustJSON(refused)})
		return
	}
	// One owner for "this turn is Copy": the workspace answer the request is
	// built from (copyTurn), never the job's stamp alone. A continuation
	// queued by an older build can name a Copy workspace with no isolate in
	// its spec, so control never stamped it, and its wall was built in the
	// open shape on a runner that needs Unix sockets closed (found in review
	// 2026-11-29, t_d30bb016c76d34ec). The one reading of the probe allows
	// the turn and names its wall's shape.
	if r.copyTurn(at) {
		msg, noSockets := r.wallReading(wallLevel(at))
		if msg != "" {
			at.space, at.ws = nil, nil
			at.finish(ctx, queue.Finish{Status: queue.Failed, Reason: queue.ReasonSetup,
				Result: mustJSON(queue.Result{Refused: msg, Status: http.StatusServiceUnavailable})})
			return
		}
		at.wallNoSockets = noSockets
	}
	// The session's earlier turns are read from control's record
	// (history.go): what this runner still holds of them goes there first,
	// and a turn whose history cannot be read there does not start.
	if sp := at.job.Spec; sp.Session != "" {
		if r.controlServesHistory() && !r.flushSession(ctx, string(sp.Session), at) {
			// A stop that ended the flush's wait for control ends the
			// turn as the stop asks (setupStopped).
			if r.setupStopped(ctx, at) {
				return
			}
			at.space = nil
			why := FlushFailed
			at.mu.Lock()
			switch {
			case at.flushTooLarge:
				why = FlushTooLarge
			case at.flushNoRoom:
				why = FlushNoRoom
			}
			at.mu.Unlock()
			at.finish(ctx, queue.Finish{Status: queue.Failed, Reason: queue.ReasonSetup,
				Result: mustJSON(queue.Result{Refused: why, Status: http.StatusServiceUnavailable})})
			return
		}
		c, err := r.continuation(string(sp.Session))
		if err != nil {
			if r.setupStopped(ctx, at) {
				return
			}
			at.space = nil
			res := queue.Result{Refused: ErrControlRead.Error(), Status: http.StatusServiceUnavailable}
			at.finish(ctx, queue.Finish{Status: queue.Failed, Reason: queue.ReasonSetup, Result: mustJSON(res)})
			return
		}
		at.ran = c.Ran
	}
	req := r.request(ctx, at)
	turn, err := r.cfg.Engine.Start(req)
	if err != nil {
		// What the engine recorded of the refused start (its run.ended and
		// the reason) goes to control's record, as a started turn's does.
		session := req.Session
		if session == "" {
			session = req.NewSession
		}
		at.forward(ctx, session, true)
		// A stop that ended a read's wait for control (History.read) ends
		// the turn as the stop asks, not as a refused start.
		if r.setupStopped(ctx, at) {
			return
		}
		res := queue.Result{Refused: "the turn could not be started", Status: http.StatusInternalServerError}
		var rf *run.Refusal
		if errors.As(err, &rf) {
			res.Refused, res.Status = rf.Msg, rf.Status
		}
		// No turn started, so it touches no copy: it records no changeset and no
		// turn.changed (AGENTS.md: a turn that cannot start stores nothing). A
		// turn never removes the copy -- the copy belongs to the workspace, not
		// the turn, and another session may be running in it or hold unapplied
		// edits (his rule, 2026-11-21; removal is a workspace event, not a turn's
		// teardown). The attempt only lets go of the copy before finishing, so
		// addChanges sees nothing to record.
		at.space = nil
		at.event("turn.refused", map[string]any{"status": res.Status})
		at.finish(ctx, queue.Finish{Status: queue.Failed, Reason: queue.ReasonSetup, Result: mustJSON(res)})
		return
	}
	at.session = turn.Session
	if at.space != nil {
		at.running.Store(at.space)
	}
	at.event("turn.created", map[string]any{"session": turn.Session, "turn": turn.ID})
	at.flush(ctx)
	// The turn's record reaches control while it runs (record.go).
	go at.live(ctx, done)
	r.follow(ctx, at, turn)
	// B15: no review teardown here. A review is a normal turn; its session and
	// copy follow the same lifecycle as any asked turn's (the ask app closes an
	// asked session when it is safe, later in milestone C).
}

// setupStopped ends an attempt whose setup a stop ended, as the stop asks
// and as follow ends a running turn: a stale attempt finishes nothing, a
// cancel is cancelled, and a runner stopping fails it with
// ReasonRunnerStopped. Whatever the setup left (a copy half made) has no
// record, so nothing loads it (isolation/remove.go). It answers false when
// no stop came, and the setup's own refusal stands.
func (r *Runner) setupStopped(ctx context.Context, at *attempt) bool {
	// The copy is let go only when a stop ends the turn here: with no stop,
	// the caller's own refusal stands with what the attempt holds, so a
	// first turn whose start was recorded still claims its workspace
	// (claim; Fable 2026-12-23: cleared first, control never learned the
	// session had a copy on this runner).
	res := mustJSON(queue.Result{Error: "the turn was stopped before it started"})
	select {
	case <-at.stale:
		at.space, at.ws = nil, nil
		r.cfg.Logf("job %s attempt %d is no longer current; its setup was stopped", at.job.ID, at.a.Number)
		return true
	default:
	}
	select {
	case <-at.cancel:
		at.space, at.ws = nil, nil
		at.finish(ctx, queue.Finish{Status: queue.Cancelled, Result: res})
		return true
	default:
	}
	if ctx.Err() != nil {
		at.space, at.ws = nil, nil
		at.finish(ctx, queue.Finish{Status: queue.Failed, Reason: ReasonRunnerStopped, Result: res})
		return true
	}
	return false
}

// errStartNotSent: a turn's start could not be sent to control's record.
var errStartNotSent = errors.New("runner: the turn's start could not be sent")

// copyTurn says the attempt's turn is a Copy turn: its workspace is a copy
// or a worktree, so it runs in the Copy wall. Copy mode is the workspace's
// sandbox kind. prepare set at.ws to the kind it opened; the job's Workspace
// row is written only when a first turn ends, so the first turn of a Copy
// workspace must read the prepared kind, not that row. The request's Copy
// and the wall's probe reading both come from this answer.
func (r *Runner) copyTurn(at *attempt) bool {
	w := at.ws
	if w == nil {
		w = at.job.Workspace
	}
	return w != nil && (w.Kind == queue.WorkspaceCopy || w.Kind == queue.WorkspaceWorktree)
}

// wallOf is the wall job's policy gives it (jobs.PolicyOf), read from
// policy.LimitsOf, the one function the turn's grant comes from too: "" for
// none, queue.WallCopy or queue.WallSandbox. The runner never reads it from a
// mode string or the job's stamp (Spec.Wall, which control keeps for older
// runners).
func wallOf(job queue.Job) string {
	return policy.LimitsOf(jobs.PolicyOf(job)).Wall
}

// wallLevel is the level of a Copy turn's wall (copyTurn): its policy's
// (wallOf), and at least the Copy wall, since a continuation an older build
// queued can name a Copy workspace with no isolate in its spec (the turn's copyTurn). The
// probe is read for this level and the engine builds this level, so a
// runner that cannot build the Sandbox wall never runs a Sandbox turn in the
// Copy one.
func wallLevel(at *attempt) string {
	if wallOf(at.job) == queue.WallSandbox {
		return queue.WallSandbox
	}
	return queue.WallCopy
}

// request is the turn the attempt runs. Its id is the job's turn. A turn
// job's first turn opens the session the queue named for it; a review opens
// one of its own, in the reviewed job's folder, as a normal turn (B12).
func (r *Runner) request(ctx context.Context, at *attempt) run.Request {
	sp := at.job.Spec
	req := run.Request{Turn: at.job.Turn, Prompt: sp.Prompt, Model: sp.Model, Workspace: string(sp.Workspace),
		IdempotencyKey: at.job.IdempotencyKey, AllowOnce: sp.AllowOnce,
		// Who asked goes to the turn as a note of the runner's own, after
		// the history (run.Request.Note).
		Note: at.localNote}
	if r.copyTurn(at) {
		req.Copy = true
		req.WallNoSockets = at.wallNoSockets
		// A Sandbox workspace's turn keeps the person's permission rules.
		req.Sandbox = wallLevel(at) == queue.WallSandbox
		// Its commands keep their caches in the workspace's own state, which
		// Close removes, never in the person's cache folders.
		// And its temp files in a folder of its own there, which Close
		// removes too: the shared /tmp is not writable in the wall.
		if at.space != nil {
			req.CopyOfWork = at.space.From != ""
			req.Cache = isolation.CacheDir(at.space)
			req.Temp = isolation.TempDir(at.space)
		}
	}
	// The agent's token for the API is control's, always: the engine makes
	// none of its own (0.6.15). Its model calls carry the stand-in, not the
	// token.
	if at.token != "" {
		req.Token, req.APIURL = at.token, r.cfg.Queue
		// The rules control took for the turn with its token: the turn's
		// commands and tools here are decided by the same rules as its calls
		// to control's API.
		req.Settings, req.RulesError = at.settings, at.rulesErr
	}
	if at.agent != nil {
		req.AgentName, req.AgentDescription, req.Install = at.agent.Name, at.agent.Description, at.agent.Install
	}
	// The turn's start is in control's record before its child starts: the
	// child may ask control at once for what control decides by that start (a
	// command, by turn.started's commands_run), and the record that goes live
	// later would come too late (2026-11-27: the gate's run_command test read
	// no limit for a turn of a current runner, 1 run in 5). Tried as a final
	// send is; a start control cannot take refuses the turn.
	if r.cfg.Forward {
		req.Recorded = func(session string) error {
			// From here the turn is in control's record, so the attempt names
			// its session at once: whatever ends the turn now, a child that
			// fails to start too, sends its run.ended to control at finish
			// (review P1, 2026-11-27: the session stayed open on control, and
			// its next turn got 409). Engine.Start calls this on the attempt's
			// own goroutine, before it returns.
			at.session = session
			if took, _ := at.forward(ctx, session, true); !took {
				return errStartNotSent
			}
			return nil
		}
	}
	// Control adds this runner's agents' credentials, and has none for
	// this agent now: the engine refuses the turn in control's words. The
	// agent's own credential is the stand-in control minted with the
	// token; a control that sent none is one from before stand-ins, and its
	// relay would want the turn token, which the agent never gets.
	// A turn on its tool's own login runs in this machine's real home, with
	// its login files open to it (run.Request.OwnLogin).
	req.OwnLogin = at.a.OwnLogin
	// Which login: control's decision, applied as it is (run.Request.HomeLogin).
	req.HomeLogin = at.a.HomeLogin
	if r.cfg.NoSecrets {
		req.StandIn, req.Signin = at.standIn, at.signin
		if at.standIn == "" && at.signin == "" && !at.a.OwnLogin {
			req.Signin = "control sent this turn no stand-in credential for its agent; update agentbus on control to this runner's version"
		}
	}
	// First turn vs continuation: the session is created before its first turn
	// (POST /api/v0/sessions), so sp.Session is always set. A session that has
	// not run a turn yet (only session.created) opens a fresh child in its
	// workspace; one with a prior run continues the conversation, on the agent
	// it names. It is told by whether the session RAN, not by its agent, which a
	// gateway session leaves empty.
	switch {
	case sp.Session != "" && at.ran:
		req.Session = string(sp.Session)
		// Whether AgentBus made the session is control's to say: only its
		// record holds session.created.
		req.Made = sp.Made
		req.Harness, req.AgentID, req.Access, req.KeyEnv, req.AgentModel = sp.Harness, sp.AgentID, sp.Access, sp.KeyEnv, sp.AgentModel
		req.AgentHome = sp.AgentHome == queue.HomeAgent
	default:
		req.Harness, req.Folder, req.FolderRef = sp.Harness, at.folder, at.ref
		req.AgentID, req.Access, req.KeyEnv, req.AgentModel = sp.AgentID, sp.Access, sp.KeyEnv, sp.AgentModel
		req.AgentHome = sp.AgentHome == queue.HomeAgent
		// The first turn opens the session the caller created for it.
		req.NewSession = string(sp.Session)
		if req.NewSession == "" {
			req.NewSession = at.job.Session
		}
	}
	// Work an agent asked for, and a delivered result, say so on their
	// turn.started, and place the turn's token in its request tree.
	l := at.job.Links
	if l.Chain != nil {
		req.Root, req.Depth = l.Chain.Root, l.Chain.Depth
	}
	switch {
	case l.Retry != nil:
		req.Origin = &event.Origin{Kind: event.OriginRetry, Session: at.job.Session, Turn: l.Retry.Of}
	case l.ResultOf != nil:
		req.Origin = &event.Origin{Kind: event.OriginResult, Session: l.ResultOf.Session, Turn: l.ResultOf.Turn,
			TurnKind: l.ResultOf.Kind, Agent: l.ResultOf.Agent, ReplyTo: l.ResultOf.ReplyTo}
	case l.Chain != nil && l.Chain.By != "":
		req.Origin = &event.Origin{Kind: event.OriginAsked, Session: l.Chain.BySession, Turn: l.Chain.By}
		req.AskedApart = sp.Asked
	}
	return req
}

// copyGone is a turn's reason when its workspace's copy is no longer on its
// machine (#197). The turn did not start, and no copy was made in its place.
// A turn's changes are read from control, never from the copy, so a turn not
// yet applied can still be applied. A close finishes with the copy gone, and
// the workspace's next turn makes a fresh copy (queue.Workspace.CopyClosed).
const copyGone = "this workspace's copy is gone from its machine, so the turn did not start. " +
	"No new copy was made, because it would undo work already applied to your folder. " +
	"Earlier turns not yet applied can still be applied. " +
	"To go on, apply what you want to keep, then close the workspace: its next turn starts from a fresh copy of your folder. " +
	"Closing drops the turns not yet applied."

// copyUnread is a turn's reason when its workspace's copy is on its machine
// but its record cannot be read. The copy may hold work, so nothing is made
// or removed in its place, and a close refuses too (closeUnread). The
// runner's log names the record's place (logUnread).
const copyUnread = "this workspace's copy is on its machine but its record cannot be read, so the turn did not start. " +
	"Nothing was changed: the copy is kept on disk where it was, and it may still hold work. " +
	"The runner's log names where the record is. " +
	"Fix the record by hand and send the turn again. " +
	"Or move the record away and close the workspace: the close removes the copy, and the next turn starts from a fresh copy of your folder."

// closeUnread is a close's or put-away's reason when the workspace's copy is
// on its machine but its record cannot be read. Nothing is removed and the
// workspace stays open.
const closeUnread = "this workspace's copy is on its machine but its record cannot be read, so the copy was not removed and the workspace stays open. " +
	"The copy is kept on disk where it was, and it may still hold work. " +
	"The runner's log names where the record is. " +
	"Fix the record by hand, or move it away and close the workspace again."

// logUnread logs, on this runner only, that what (a turn, a close) was
// refused because the record of the copy id cannot be read, and where that
// record is in each workdir, so the person can find it. Fixed wording.
func (r *Runner) logUnread(id, what string) {
	if r.cfg.Logf == nil {
		return
	}
	where := ""
	for _, wd := range r.workdirs() {
		if _, err := isolation.LoadID(wd, id); errors.Is(err, isolation.ErrSpaceUnread) {
			where = isolation.RecordPath(wd, id)
			break
		}
	}
	r.cfg.Logf("%s of workspace %s was refused: the record of its copy cannot be read, and the copy is kept as it is (record: %s)",
		what, id, where)
}

// logGone logs, on this runner only, that a turn was refused because its
// workspace's copy id is gone from this runner. Fixed wording.
func (r *Runner) logGone(id, job string) {
	if r.cfg.Logf != nil {
		r.cfg.Logf("the turn of job %s was refused: the copy of workspace %s is gone from this runner, and no copy was made in its place", job, id)
	}
}

// prepare finds or makes the job's workspace and records where its turn
// starts. A session's first job in a folder with Isolate gets an isolated
// copy (package isolation), made the way isolation.Pick chooses. A folder
// without Isolate is used as it is. A later job runs in its session's
// workspace. It answers why the job cannot run, or nil.
func (r *Runner) prepare(ctx context.Context, at *attempt) *queue.Result {
	sp := at.job.Spec
	// A workspace whose record names a copy runs in that copy when it is on
	// this runner, before anything else is read. The copy is self-contained: it
	// needs no source folder, so a continuation whose folder was removed or
	// moved still runs (P2 #1). A copy whose record cannot be read is never
	// taken as gone: it may hold work, so the turn fails and nothing is made in
	// its place. A missing copy is made again only when a close or put-away
	// removed it (CopyClosed). Otherwise the turn fails, and no copy is made in
	// its place: a new copy under the same id would start from the folder, and
	// its first diff would carry the folder's differences from the old copy as
	// this turn's work, so an apply would undo what earlier turns applied
	// (#197). Only isolate makes a copy.
	//
	// A git worktree, a method retired in 0.6.12, takes no turn, with a record
	// or without, and nothing below runs for it: a folder branch would make a
	// new copy in its place.
	if w := at.job.Workspace; w != nil && w.Kind == queue.WorkspaceWorktree {
		return &queue.Result{Refused: isolation.ErrRetired.Error(), Status: http.StatusConflict}
	}
	if w := at.job.Workspace; w != nil && w.Space != "" && w.Kind == queue.WorkspaceCopy {
		res, err := r.loadCopy(at, *w)
		switch {
		case err == nil:
			return res
		case errors.Is(err, isolation.ErrOldGit):
			return &queue.Result{Refused: copyOldGit, Status: http.StatusConflict}
		case !errors.Is(err, isolation.ErrNoSpace):
			r.logUnread(w.Space, "the turn of job "+at.job.ID)
			return &queue.Result{Refused: copyUnread, Status: http.StatusInternalServerError}
		case !w.CopyClosed:
			r.logGone(w.Space, at.job.ID)
			return &queue.Result{Refused: copyGone, Status: http.StatusGone}
		}
	}
	// A fork once made never needs its source again (2026-12-09). When its own
	// copy was made and later removed (a put-away or a close, CopyClosed), its
	// next turn makes it again from the source's checkpoint while the source's
	// copy on this runner still holds it. When that copy is gone, or holds the
	// checkpoint no more (a discard pruned it, or the copy was made again
	// under its id), it makes a fresh copy of its folders, as any copy
	// workspace's next turn does after a close: the source went only once its
	// work was applied or discarded, or by the person. A source whose record
	// or checkpoints cannot be read is not taken as gone, and its fork's turn
	// is refused below as before. A fork never made still needs its source.
	if sp.Fork != nil {
		if w := at.job.Workspace; w != nil && w.CopyClosed && !r.sourceHolds(*sp.Fork) {
			sp.Fork = nil
		}
	}
	switch {
	// B15: no review workspace recipe. A review is a normal turn, so it runs in
	// a fresh copy of the folder like any asked turn and reads the reviewed
	// turn's diff through its call_api tool, not from a copy of its workspace.
	case sp.Repo != "" || sp.RepoRef != "":
		// A worktree of a repo at a commit: the git worktree method, retired
		// in 0.6.12. Only a job stored before then can still name one.
		return &queue.Result{Refused: worktreeRetired, Status: http.StatusBadRequest}
	case sp.Fork != nil:
		// A workspace made from another workspace's copy: the first turn makes
		// it from the source's copy on this runner, as it was at the checkpoint
		// (isolation, fork.go). The source's own folders are never read.
		if !sp.Isolate {
			return &queue.Result{Refused: "a workspace made from another workspace's copy runs in a copy", Status: http.StatusBadRequest}
		}
		src, err := r.loadSpace(queue.Workspace{Space: string(sp.Fork.Workspace)})
		if err == nil {
			// An overlay copy left unmounted after a restart is mounted again
			// before its files are read.
			err = isolation.Remount(src)
		}
		if err != nil {
			return &queue.Result{Refused: forkNoSource, Status: http.StatusConflict}
		}
		at.ref = sp.FolderRef
		b, _ := isolation.Get(isolation.Copy)
		return r.isolate(ctx, at, b, isolation.Request{From: src, FromCheckpoint: sp.Fork.Checkpoint, Ref: sp.FolderRef})
	case len(sp.Folders) > 0:
		// A workspace with several folders: one copy holds each side by side,
		// made by the copy backend (only it copies several folders).
		if !sp.Isolate {
			return &queue.Result{Refused: "a workspace with several folders runs in a copy; it cannot work in its folders directly", Status: http.StatusBadRequest}
		}
		places := make([]isolation.Place, len(sp.Folders))
		for i, p := range sp.Folders {
			folder, ok := r.folderPath("", p.Ref, sp.Machine)
			if !ok {
				return &queue.Result{Refused: folderUnknown, Status: http.StatusBadRequest}
			}
			if info, err := os.Stat(folder); err != nil || !info.IsDir() {
				return &queue.Result{Refused: "a folder of the workspace is not an existing directory", Status: http.StatusBadRequest}
			}
			places[i] = isolation.Place{Name: string(p.Name), Folder: folder, Ref: p.Ref}
		}
		b, _ := isolation.Get(isolation.Copy)
		return r.isolate(ctx, at, b, isolation.Request{Places: places})
	case sp.Folder != "" || sp.FolderRef != "":
		// A first turn: its workspace has no copy yet, so it makes one from
		// the folder.
		// A session runs on the machine that holds its folder: this one.
		folder, ok := r.folderPath(sp.Folder, sp.FolderRef, sp.Machine)
		if !ok {
			return &queue.Result{Refused: folderUnknown, Status: http.StatusBadRequest}
		}
		at.ref = sp.FolderRef
		if at.ref == "" && r.cfg.Folders != nil {
			at.ref = folders.Ref(folder)
		}
		if res := r.remount(at, folder); res != nil {
			return res
		}
		if info, err := os.Stat(folder); err != nil || !info.IsDir() {
			at.folder = folder
			return nil // the engine refuses it, in its own words
		}
		if sp.Isolate {
			// A policy the turn cannot use refuses it here, before a copy is
			// made for a turn the engine would refuse.
			_, err := r.policyOf(at)
			var se *settings.Error
			switch {
			case errors.As(err, &se):
				return &queue.Result{Refused: se.Where + " cannot be used, so the turn did not start: " + se.Why + ". " + se.Fix + ", and send the turn again.",
					Status: http.StatusBadRequest}
			case err != nil:
				return &queue.Result{Refused: "the permissions cannot be read, so the turn did not start; fix them and send the turn again"}
			}
			// The workspace's sandbox is the one switch for copy-or-folder;
			// AgentBus picks how the copy is made.
			return r.isolate(ctx, at, pick(), isolation.Request{Folder: folder, Ref: at.ref})
		}
		at.folder = folder
		at.ws = &queue.Workspace{Kind: queue.WorkspaceFolder, FolderRef: at.ref}
	case at.job.Workspace != nil:
		w := *at.job.Workspace
		at.folder = r.workspaceDir(w)
		if w.Kind == queue.WorkspaceCopy {
			if s, err := r.loadSpace(w); err == nil {
				at.space = s
				return r.checkpointStart(at)
			}
		}
	default:
		// A turn's place -- its folder -- comes from its WORKSPACE, the one
		// source (his rule, 2026-11-21), not from a session continuation, which
		// is empty for a new or asked session that has not run a turn yet. A
		// direct (sandbox false) workspace runs here: its folder is on its
		// workspace.created. A session the record places in no workspace, or one
		// whose workspace names no folder, has nowhere to run and is refused.
		// Since protocol 15 control names a direct workspace's folder on the
		// job (jobs.directFolder), and this runner's store, which removes what
		// control holds, is not read for it.
		if sp.Workspace != "" && !r.controlServesHistory() {
			if w, ok, err := r.cfg.Store.Workspace(sp.Workspace); err == nil && ok {
				at.folder = w.Folder
			}
		}
		if at.folder == "" && sp.Session != "" {
			// A legacy session with no workspace record of its own: its folder is
			// on its own run events, as the session's record holds them.
			if c, err := r.continuation(string(sp.Session)); err == nil && c.Known {
				at.folder = c.Folder
			}
		}
		if at.folder == "" && sp.Session != "" {
			return &queue.Result{Refused: "no such session", Status: http.StatusNotFound}
		}
	}
	return r.useFolder(at)
}

// worktreeRetired: a first job asked for a worktree of a repo at a commit, a
// method retired in 0.6.12.
const worktreeRetired = "AgentBus no longer makes a git worktree of a repo at a commit; start the session on a folder"

// sourceHolds says whether the copy a fork is made from is on this runner
// and holds the fork's checkpoint. Only a copy known gone, or known to hold
// no such checkpoint, answers false: one that cannot be read answers true,
// so the fork's turn is refused as it was rather than made from the folder.
func (r *Runner) sourceHolds(f queue.Fork) bool {
	src, err := r.loadSpace(queue.Workspace{Space: string(f.Workspace)})
	if errors.Is(err, isolation.ErrNoSpace) {
		return false
	}
	if err != nil {
		return true
	}
	b, ok := isolation.Get(src.Backend)
	if !ok {
		return true
	}
	list, err := b.Checkpoints(src)
	if err != nil {
		return true
	}
	for _, c := range list {
		if c.Name == f.Checkpoint {
			return true
		}
	}
	return false
}

// forkNoSource: a workspace made from another's copy found no copy of the
// source on this runner: it was closed or put away before the first turn ran.
const forkNoSource = "the workspace this one is made from has no copy on this runner any more (it was closed or put away), so this workspace's copy cannot be made"

// workspaceDir is where a session's workspace is on this runner: its
// space's folder, a folder used as it is, or the path a session made
// before ids recorded.
func (r *Runner) workspaceDir(w queue.Workspace) string {
	switch {
	case w.Space != "":
		if s, err := r.loadIn(func(wd string) (*isolation.Space, error) { return isolation.LoadID(wd, w.Space) }); err == nil {
			return s.Dir
		}
		return ""
	case w.FolderRef != "":
		if r.cfg.Folders != nil {
			p, _ := r.cfg.Folders.Path(w.FolderRef)
			return p
		}
		return ""
	}
	return w.Folder
}

// loadSpace is the space of a session's workspace, ready to use: with this
// runner's blob store and lender.
func (r *Runner) loadSpace(w queue.Workspace) (*isolation.Space, error) {
	var s *isolation.Space
	var err error
	if w.Space != "" {
		s, err = r.loadIn(func(wd string) (*isolation.Space, error) { return isolation.LoadID(wd, w.Space) })
	} else {
		s, err = r.loadIn(func(wd string) (*isolation.Space, error) { return isolation.Load(wd, w.Folder) })
	}
	if err != nil {
		return nil, err
	}
	r.equip(s)
	return s, nil
}

// equip gives s what reads its base content.
func (r *Runner) equip(s *isolation.Space) {
	s.Blobs, s.Lender = r.cfg.Blobs, r.cfg.Lender
}

// policyOf is the policy at's turn runs under: the one control took for it
// when its attempt started, as the engine reads it (run.Engine.settingsFor),
// so an edit made since applies from the next turn. A control that sent none
// (before 0.6.x) leaves the runner's own settings, read now.
func (r *Runner) policyOf(at *attempt) (settings.Policy, error) {
	at.mu.Lock()
	rs, rulesErr := at.settings, at.rulesErr
	at.mu.Unlock()
	switch {
	case rulesErr != nil:
		return settings.Policy{}, rulesErr
	case rs != nil:
		snap, err := settings.FromRunner(*rs)
		return snap.Policy, err
	}
	return r.policy()
}

// policy is the settings' policy, or the defaults with no settings.
func (r *Runner) policy() (settings.Policy, error) {
	if r.cfg.Settings == nil {
		return settings.DefaultPolicy(), nil
	}
	p, _, err := r.cfg.Settings.Policy()
	return p, err
}

// loadCopy loads the workspace's copy w on this runner, if it is there, and
// names where the turn's diff starts. err is nil when a copy was loaded, and
// res is then the checkpoint-start result (nil on success, else why the turn
// cannot run); else err is isolation.ErrNoSpace when no copy is there, or why
// the one there cannot be read. A turn whose workspace already has a copy loads it rather
// than making a second (one workspace, one copy), and a copy is self-contained:
// it needs no source folder, so a continuation whose source folder was removed
// or moved still runs and records its changeset (P2 #1). The copy is loaded by
// its space id (w.Space); a folder-kind record has none and the caller does not
// pass one here.
func (r *Runner) loadCopy(at *attempt, w queue.Workspace) (res *queue.Result, err error) {
	s, err := r.loadSpace(w)
	if err != nil {
		return nil, err
	}
	// Name the folder reference the session's first turn records (folder_ref on
	// run.started and turn.started), without touching the source folder: an
	// asked or second session's first turn reuses an existing copy here and still
	// needs its workspace's folder_ref, or that event -- and every continuation
	// after it -- loses the folder (a remote runner's record keeps only the ref).
	// The spec carries it (control stamps it from the record); a job with none
	// falls back to the copy's saved ref. A caller that already set at.ref (the
	// folder/repo cases, before isolate) keeps it.
	if at.ref == "" {
		at.ref = at.job.Spec.FolderRef
		if at.ref == "" {
			at.ref = s.Ref
		}
	}
	if isolation.Retired(s) {
		return &queue.Result{Refused: isolation.ErrRetired.Error(), Status: http.StatusConflict}, nil
	}
	at.space, at.folder = s, s.Dir
	at.ws = &queue.Workspace{Kind: queue.WorkspaceCopy, Space: s.ID}
	if b, ok := isolation.Get(s.Backend); ok {
		if base, err := b.Checkpoint(s, isolation.Base); err == nil {
			at.ws.Snapshot = base.Root
		}
	}
	return r.checkpointStart(at), nil
}

// closeWork removes the copy through its backend. A missing copy is success.
func (r *Runner) closeWork(at *attempt) queue.Finish {
	w := queue.Workspace{Space: string(at.job.Spec.Workspace)}
	if at.job.Workspace != nil {
		w = *at.job.Workspace
	}
	// The backend removes the copy with everything of it, its temps outside
	// the runner's folder too, under the key of the job's own copy lock.
	// Its record of use goes as the job ends (endJob).
	if err := r.remove(w, copyKeyOf(at.job)); err != nil {
		msg := "the copy could not be removed, so the workspace stays open"
		if errors.Is(err, isolation.ErrSpaceUnread) {
			msg = closeUnread
		}
		return queue.Finish{Status: queue.Failed, Reason: queue.ReasonSetup,
			Result: mustJSON(queue.Result{Refused: msg, Status: http.StatusInternalServerError})}
	}
	return queue.Finish{Status: queue.Finished}
}

// discardWork resets the workspace's copy to the checkpoint the discard names
// (its Restore, or the copy's base when empty), on the runner holding the copy.
// It drops the unapplied turns' file changes from the copy and never touches the
// person's folder. Control records workspace.discarded from the job.
func (r *Runner) discardWork(at *attempt) queue.Finish {
	refuse := func(msg string, status int) queue.Finish {
		return queue.Finish{Status: queue.Failed, Reason: queue.ReasonSetup,
			Result: mustJSON(queue.Result{Refused: msg, Status: status})}
	}
	// Find the copy to reset: the workspace's copy row, or -- when the first turn
	// was lost or stopped before control recorded one -- a copy it left on disk
	// under the workspace id. A folder-kind record (direct mode) has no copy.
	var s *isolation.Space
	var loadErr error
	if w := at.job.Workspace; w != nil && (w.Kind == queue.WorkspaceCopy || w.Kind == queue.WorkspaceWorktree) {
		s, loadErr = r.loadSpace(*w)
	} else if ws := at.job.Spec.Workspace; ws != "" {
		s, loadErr = r.loadSpace(queue.Workspace{Space: string(ws)})
	}
	if errors.Is(loadErr, isolation.ErrDiscardRecovery) {
		return refuse("the interrupted discard could not be recovered. The original copy is still saved; fix the runner's storage and retry", http.StatusInternalServerError)
	}
	if s == nil {
		// No copy anywhere to reset. Refuse, so a discard that reset nothing does
		// NOT record a workspace.discarded or answer "discarded".
		return refuse("there is no sandbox copy to discard", http.StatusBadRequest)
	}
	if isolation.Retired(s) {
		// A worktree an older version made: it was never reset, and is not now.
		return refuse(isolation.ErrNoRestore.Error(), http.StatusBadRequest)
	}
	b, ok := isolation.Get(s.Backend)
	if !ok {
		return refuse("the copy could not be read, so nothing was discarded", http.StatusInternalServerError)
	}
	// A copy left unmounted after a restart is mounted again before the reset.
	if err := isolation.Remount(s); err != nil {
		return refuse("the copy could not be read, so nothing was discarded", http.StatusInternalServerError)
	}
	target := at.job.Spec.Restore
	if target == "" {
		target = isolation.Base
	}
	if err := b.RestoreTo(s, target); err != nil {
		if errors.Is(err, isolation.ErrNoRestore) {
			return refuse(err.Error(), http.StatusBadRequest)
		}
		if errors.Is(err, isolation.ErrRepoInTheWay) || errors.Is(err, isolation.ErrDiscardEntry) {
			return refuse(err.Error(), http.StatusConflict)
		}
		if errors.Is(err, isolation.ErrDiscardRecovery) {
			return refuse("the interrupted discard could not be recovered. The original copy is still saved; fix the runner's storage and retry", http.StatusInternalServerError)
		}
		return refuse("the copy could not be reset to the last applied state, so nothing was discarded", http.StatusInternalServerError)
	}
	return queue.Finish{Status: queue.Finished}
}

// updateWork merges the person's folder as it is now into the workspace's copy
// by a three-way merge in the copy's private git (isolation.UpdateFrom), on the
// runner holding the copy. That runner must also own the folder (the local fast
// path), so it can read the folder for the "theirs" side; a copy and folder on
// different machines are refused for now. A clean merge publishes the folder's
// current state (the new apply baseline) and the merge as changesets and answers
// them; a conflict answers the files and changes nothing. The person's folder is
// only read, never written. Control records workspace.updated from the finish.
func (r *Runner) updateWork(ctx context.Context, at *attempt) queue.Finish {
	ctx, stop := attemptContext(ctx, at)
	defer stop()
	sp := at.job.Spec
	refuse := func(msg string, status int) queue.Finish {
		return queue.Finish{Status: queue.Failed, Reason: queue.ReasonSetup,
			Result: mustJSON(queue.Result{Refused: msg, Status: status})}
	}
	// The copy to merge into: the workspace's copy row, or a copy left on disk
	// under the workspace id, exactly as discardWork finds it.
	var s *isolation.Space
	if w := at.job.Workspace; w != nil && (w.Kind == queue.WorkspaceCopy || w.Kind == queue.WorkspaceWorktree) {
		if sp2, err := r.loadSpace(*w); err == nil {
			s = sp2
		}
	} else if ws := sp.Workspace; ws != "" {
		if sp2, err := r.loadSpace(queue.Workspace{Space: string(ws)}); err == nil {
			s = sp2
		}
	}
	if s == nil {
		return refuse("there is no sandbox copy to update", http.StatusBadRequest)
	}
	if isolation.Retired(s) {
		// A worktree an older version made: it was never updated, and is not now.
		return refuse(isolation.ErrNoUpdate.Error(), http.StatusBadRequest)
	}
	b, ok := isolation.Get(s.Backend)
	if !ok {
		return refuse("the copy could not be read, so nothing was updated", http.StatusInternalServerError)
	}
	if err := isolation.Remount(s); err != nil {
		return refuse("the copy could not be read, so nothing was updated", http.StatusInternalServerError)
	}
	// Reading the folder for "theirs" needs it on this machine: the copy's runner
	// must own the folder. A far runner holding only the copy cannot read it yet.
	if r.cfg.FolderSide == nil || r.cfg.Folders == nil || sp.Machine != r.cfg.Folders.Machine() {
		return refuse("update needs the copy and the folder on one machine; it is not available for a copy on another machine yet", http.StatusBadRequest)
	}
	// Each part of the copy reads its own folder: the workspace's one, or each
	// of its several. A copy of one folder made before its parts named the
	// folder's reference is the job's folder.
	paths := func(ref string) (string, bool) {
		if ref == "" {
			ref = sp.FolderRef
		}
		return r.folderPath("", ref, sp.Machine)
	}
	places := sp.Places()
	if len(places) == 0 {
		return refuse(folderUnknown, http.StatusBadRequest)
	}
	for _, p := range places {
		if _, ok := paths(p.Ref); !ok {
			return refuse(folderUnknown, http.StatusBadRequest)
		}
	}
	res, err := b.UpdateFrom(s, sp.Restore, paths, sp.Merge)
	if err != nil {
		if errors.Is(err, isolation.ErrNoUpdate) {
			return refuse(err.Error(), http.StatusBadRequest)
		}
		if errors.Is(err, isolation.ErrNoFolder) {
			return refuse(folderUnknown, http.StatusBadRequest)
		}
		if errors.Is(err, isolation.ErrRepoInTheWay) {
			return refuse(err.Error(), http.StatusConflict)
		}
		if ctx.Err() != nil {
			return refuse("the update was stopped; nothing was changed", http.StatusConflict)
		}
		return refuse("the folder could not be merged into the copy, so nothing was updated", http.StatusInternalServerError)
	}
	if !res.Clean {
		// A real conflict: nothing changed. Finished, with the files, so control
		// records workspace.updated(result conflict) and the person can ask the
		// agent to resolve them.
		return queue.Finish{Status: queue.Finished,
			Result: mustJSON(queue.Result{Update: &queue.UpdateResult{Conflicts: res.Conflicts, Unmergeable: res.Unmergeable}})}
	}
	// Publish the folder's current state (the new apply baseline) and the merge as
	// changesets, so an apply reads them from the store by blob. UpdateFrom has
	// already advanced the copy to the merge; if a publish fails (or the runner
	// has no store), the merge is not recorded, so the copy must go back to its
	// pre-update head, or a later turn would checkpoint an unrecorded merge and a
	// later apply could write the folder's imported content wrongly.
	undo := func(msg string) queue.Finish {
		if res.PriorHead != "" {
			if err := b.RollbackUpdate(s, res.PriorHead); err != nil {
				// The copy could not be reset to its pre-update state, so it may hold
				// the merge control is not recording. Say so rather than report a plain
				// failure: a later turn must not reuse a copy in an unknown state.
				return refuse("the folder could not be merged and the copy could not be reset; discard this session's changes before continuing", http.StatusInternalServerError)
			}
		}
		return refuse(msg, http.StatusInternalServerError)
	}
	fromCS, err := r.publish(ctx, s, res.Theirs)
	if err != nil {
		return undo("the merge could not be saved, so nothing was updated")
	}
	toCS, err := r.publish(ctx, s, res.Merged)
	if err != nil {
		return undo("the merge could not be saved, so nothing was updated")
	}
	if fromCS == "" || toCS == "" {
		return undo("this runner has no store to save the merge, so nothing was updated")
	}
	return queue.Finish{Status: queue.Finished, Result: mustJSON(queue.Result{Update: &queue.UpdateResult{
		From: fromCS, To: toCS, TheirsCheckpoint: res.Theirs, MergedCheckpoint: res.Merged, Unresolved: res.Unresolved}})}
}

// isolate opens a session's first job's copy with b, and its turn starts
// from the copy's first checkpoint. The copy stops being made when ctx ends.
func (r *Runner) isolate(ctx context.Context, at *attempt, b isolation.Backend, req isolation.Request) *queue.Result {
	if r.cfg.Workdir == "" {
		return &queue.Result{Refused: "this runner has no workdir for isolated copies"}
	}
	// The copy is named after its workspace, so every session of a workspace
	// (the person's, and any agent it asks) shares one copy, and an asked turn
	// edits the asker's copy. Falls back to the session for a job with no
	// workspace (hook or legacy traffic).
	req.Key = copyKeyOf(at.job)
	if req.ID == "" {
		req.ID = req.Key.String()
	}
	req.Workdir, req.Ctx, req.HoldCopy = r.cfg.Workdir, ctx, r.cfg.HoldCopy
	// One copy per workspace, made once: two first turns of one workspace (a
	// caller started two of its sessions at once) would otherwise both find no
	// copy and both open <workdir>/<req.ID>, racing in the copy backend. The
	// per-workspace lock lets the first make it and the rest load it.
	mu, _ := r.openMu.LoadOrStore(req.ID, &sync.Mutex{})
	lk := mu.(*sync.Mutex)
	lk.Lock()
	defer lk.Unlock()
	// A turn whose workspace already has a copy on this runner loads it rather
	// than making a second, so one workspace is one copy: an asked turn edits the
	// asker's copy, and a retake after a restart finds the same one (his
	// decision, 2026-11-21). The copy is keyed by the workspace id (req.ID).
	// Here the record names no open copy (prepare refuses a turn whose recorded
	// copy is gone): one found is what a first turn made before control recorded
	// it.
	res, err := r.loadCopy(at, queue.Workspace{Space: req.ID})
	switch {
	case err == nil:
		return res
	case errors.Is(err, isolation.ErrOldGit):
		return &queue.Result{Refused: copyOldGit, Status: http.StatusConflict}
	case !errors.Is(err, isolation.ErrNoSpace):
		r.logUnread(req.ID, "the turn of job "+at.job.ID)
		return &queue.Result{Refused: copyUnread, Status: http.StatusInternalServerError}
	}
	s, err := b.Open(req)
	var rf *isolation.Refusal
	switch {
	case errors.As(err, &rf):
		return &queue.Result{Refused: rf.Msg, Status: http.StatusBadRequest}
	case err != nil:
		// The backend's own words go to the service log only: they can name
		// paths on this runner.
		r.cfg.Logf("the %s for job %s could not be made: %s", b.Name(), at.job.ID, err)
		return &queue.Result{Refused: "the copy of the folder could not be made"}
	}
	if s.Fallback != "" {
		// Not an error: the session runs, in a copy made another way.
		r.cfg.Logf("job %s: %s", at.job.ID, s.Fallback)
	}
	kind := queue.WorkspaceCopy
	r.equip(s)
	at.space, at.folder = s, s.Dir
	at.ws = &queue.Workspace{Kind: kind, Space: s.ID}
	// The session's snapshot id: the copy as it was made.
	if base, err := b.Checkpoint(s, isolation.Base); err == nil {
		at.ws.Snapshot = base.Root
	}
	if res := r.checkpointStart(at); res != nil {
		// A turn never removes the copy, even one it just made: the copy belongs
		// to the workspace and removal is a workspace event, not a turn's
		// teardown (his rule, 2026-11-21). The attempt only lets go of it.
		at.space, at.ws = nil, nil
		return res
	}
	ready := map[string]any{"kind": kind, "space": s.ID}
	if at.ws.Snapshot != "" {
		ready["snapshot"] = at.ws.Snapshot
	}
	if s.Ref != "" {
		ready["folder_ref"] = s.Ref
	}
	if s.Method != "" {
		ready["method"] = s.Method
	}
	if s.Fallback != "" {
		ready["fallback"] = s.Fallback
	}
	if s.From != "" {
		ready["from"] = s.From
		ready["from_checkpoint"] = s.FromCheckpoint
	}
	at.event("workspace.ready", ready)
	return nil
}

// copyOldGit: the copy was made before 0.6.11, and may hold a .git below its
// top that leads to the person's repo (isolation.ErrOldGit). It is refused,
// never repaired.
const copyOldGit = "this workspace's copy was made by an AgentBus older than 0.6.11; close the session and start a new one"

// checkpointStart names the checkpoint the turn's diff starts from: the
// end of the session's latest turn whose changes control holds
// (Workspace.DiffFrom), else the copy's Base. Whatever the copy holds since
// (from a turn whose runner was lost, or whose finish control refused) is
// then in this turn's diff, as an apply up to it would write it.
func (r *Runner) checkpointStart(at *attempt) *queue.Result {
	if isolation.Retired(at.space) {
		return &queue.Result{Refused: isolation.ErrRetired.Error(), Status: http.StatusConflict}
	}
	b, ok := isolation.Get(at.space.Backend)
	if !ok {
		return &queue.Result{Refused: "the workspace could not be read"}
	}
	// After a restart an overlay copy is not mounted; the turn needs it.
	if err := isolation.Remount(at.space); err != nil {
		r.cfg.Logf("the copy for job %s could not be mounted again: %s", at.job.ID, err)
		return &queue.Result{Refused: "the workspace could not be read"}
	}
	list, err := b.Checkpoints(at.space)
	if err != nil {
		return &queue.Result{Refused: "the workspace could not be read"}
	}
	at.start = isolation.Base
	if w := at.job.Workspace; w != nil && w.DiffFrom != "" {
		for _, c := range list {
			if c.Name == w.DiffFrom {
				at.start = c.Name
			}
		}
	}
	// An update a turn left part way is finished before this one starts.
	if why := at.finishPartWay(); why != "" {
		return &queue.Result{Refused: why}
	}
	return nil
}

// remount mounts again the copy that holds folder, when folder is in a copy
// this runner made: a review names its author's copy, and that review's
// session, or a session that named such a folder, continues there. After a
// restart the copy's mount is gone until then.
func (r *Runner) remount(at *attempt, folder string) *queue.Result {
	// The folder as the disk finds it: one that leads into a copy through a
	// symbolic link is in that copy.
	s, err := r.loadIn(func(wd string) (*isolation.Space, error) { return isolation.LoadFolder(wd, folder) })
	switch {
	case errors.Is(err, isolation.ErrNoSpace), errors.Is(err, isolation.ErrOutside):
		return nil // not in a copy
	case errors.Is(err, isolation.ErrOldGit):
		return &queue.Result{Refused: copyOldGit}
	case err != nil:
		return &queue.Result{Refused: "the workspace could not be read"}
	}
	if err := isolation.Remount(s); err != nil {
		r.cfg.Logf("the copy for job %s could not be mounted again: %s", at.job.ID, err)
		return &queue.Result{Refused: "the workspace could not be read"}
	}
	return nil
}

// useFolder readies a folder the job uses as it is (Direct): the turn changes
// it in place, and AgentBus keeps no record of those changes. A folder in a
// copy this runner made is mounted again first.
func (r *Runner) useFolder(at *attempt) *queue.Result {
	if at.folder == "" {
		return nil // no folder: the engine still runs the turn, or refuses it
	}
	return r.remount(at, at.folder)
}

// follow waits for the turn to end, then finishes the attempt with how it
// ended. A cancel or a shutdown stops the turn. A stale attempt stops the
// turn and finishes nothing: the queue has already settled it.
func (r *Runner) follow(ctx context.Context, at *attempt, turn *run.Turn) {
	// The agent is counted until its turn has ended, or the runner let go of
	// it (Agents), not while its end is sent.
	agentEnded := at.agentEnded
	quit, cancelCh := ctx.Done(), (<-chan struct{})(at.cancel)
	cancelled, shutdown, timedOut := false, false, false
	var limit <-chan time.Time // the turn's time limit, when it has one
	if s := at.job.Spec.TimeLimit; s > 0 && r.cfg.LimitAfter != nil {
		limit = r.cfg.LimitAfter(time.Duration(s) * time.Second)
	} else if s > 0 {
		t := time.NewTimer(time.Duration(s) * time.Second)
		defer t.Stop()
		limit = t.C
	}
	var stopWait <-chan time.Time // set once a stop is sent
	stop := func(why string) {
		at.event("turn.stop", map[string]any{"why": why, "running": r.cfg.Engine.Stop(turn.ID)})
		if stopWait == nil {
			stopWait = time.After(r.cfg.StopWait)
		}
	}
wait:
	for {
		select {
		case <-turn.Done():
			break wait
		case <-quit:
			// The runner is stopping, as the service is: the turn is
			// interrupted, not stopped by a person, so its next turn says
			// its agent was stopped.
			quit, shutdown = nil, true
			at.event("turn.stop", map[string]any{"why": ReasonRunnerStopped, "running": r.cfg.Engine.Interrupt(turn.ID)})
			if stopWait == nil {
				stopWait = time.After(r.cfg.StopWait)
			}
		case <-cancelCh:
			cancelCh, cancelled = nil, true
			stop("cancel")
		case <-limit:
			limit, timedOut = nil, true
			stop(queue.ReasonTimeout)
		case <-at.stale:
			stop("stale")
			select {
			case <-turn.Done():
			case <-time.After(r.cfg.StopWait):
			}
			r.cfg.Logf("job %s attempt %d is no longer current; its turn was stopped", at.job.ID, at.a.Number)
			return
		case <-stopWait:
			// The stop's SIGKILL came and went and the turn has not ended:
			// its run.ended waits on something. The job ends now and
			// says so; the turn ends on its own.
			agentEnded()
			at.event("turn.unended", map[string]any{"turn": turn.ID})
			res := queue.Result{Session: turn.Session, Error: "the turn was stopped and had not ended in time"}
			f := queue.Finish{Status: queue.Failed, Reason: ReasonRunnerStopped, Result: mustJSON(res)}
			if cancelled && !shutdown {
				f = queue.Finish{Status: queue.Cancelled, Result: mustJSON(res)}
			}
			at.finish(ctx, f)
			return
		}
	}
	agentEnded()
	// A harness that keeps its own list of models in the session's home
	// may have just written it: control hears of it now, not at the next
	// probe (run.Engine.Models).
	if h, ok := harness.Get(at.job.Spec.Harness); ok && h.Info().ModelsCache != "" {
		go r.beat(ctx)
	}
	end := turn.Ended()
	res := queue.Result{Session: turn.Session, ExitCode: &end.ExitCode, Stopped: end.Stopped, Unsettled: end.Unsettled, State: store.TurnFailed}
	if end.ExitCode == 0 {
		res.State = store.TurnCompleted
	}
	if list, err := r.cfg.Store.Turns(store.TurnQuery{Session: turn.Session, Turn: turn.ID, Limit: 1}); err == nil && len(list.Turns) > 0 {
		t := list.Turns[0]
		res.State, res.Error, res.ModelCalls, res.CostUSD = t.State, t.Error, t.ModelCalls, t.CostUSD
	}
	// A harness with no model: its result is its output's end and its exit
	// code, as a command's was. How long it ran is the record's, from the
	// turn's start to its end (queue.SpanReader), never this attempt's clock,
	// which misses the attempts before it. A turn stopped by its time limit
	// says so.
	noModel := false
	if h, ok := harness.Get(at.job.Spec.Harness); ok && h.Info().NoModel {
		noModel = true
		res.Output, res.OutputBytes = end.Output, end.OutputBytes
		// Its error line is its own stderr, already at the end of its output.
		res.Error = ""
	}
	res.TimedOut = timedOut
	// The turn's reply is not copied into the result: it lives once in the
	// record (its model.responded event). Control reads a review's verdict,
	// and an asked result's reply, from there by the turn (store.TurnText).
	at.event("turn.ended", map[string]any{"state": res.State, "exit_code": end.ExitCode})
	f := queue.Finish{Result: mustJSON(res)}
	switch {
	case shutdown:
		f.Status, f.Reason = queue.Failed, ReasonRunnerStopped
	case timedOut:
		f.Status, f.Reason = queue.Failed, queue.ReasonTimeout
	case cancelled:
		f.Status = queue.Cancelled
	case res.State == store.TurnCompleted:
		// The record's word for a turn that ended well (A2A's): the store
		// read above sets it. Checked against "finished" until 2026-12-08,
		// which the store no longer says, so every turn ended failed.
		f.Status = queue.Finished
	case noModel:
		// A command line that exited non-zero, as a command's end said.
		f.Status, f.Reason = queue.Failed, queue.ReasonExit
	default:
		f.Status, f.Reason = queue.Failed, queue.ReasonAgent
	}
	at.finish(ctx, f)
}

// finishMargin is room in a finish body for what is set after the changes
// are sized: the session, its workspace and the last event sequence.
const finishMargin = 16 << 10

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// waitDown waits the take loops' retry (r.down) after a heartbeat of a
// restart (the identity check or the first report) that control did not
// answer (status 0) or answered with status, and says false once ctx ended.
// A runner that is stopping logs no retry. up's built-in runner (Config.Retire)
// stops at status 0: up may be gone, nothing watches for that before Enroll
// returns (watchRetire, cmd/agentbus/builtin.go), and an up that still runs
// starts the next one.
func (r *Runner) waitDown(ctx context.Context, status int) bool {
	if ctx.Err() != nil || (r.cfg.Retire != nil && status == 0) {
		return false
	}
	wait, grew := r.down.failed(clock.Now())
	if grew {
		r.cfg.Logf("%s", retryLine(r.cfg.Queue, "a heartbeat", status, wait))
	}
	return sleep(ctx, wait)
}

// sleep waits d, or until ctx ends, and says whether it waited all of d.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// call POSTs body as JSON (or GETs with a nil body to a path that takes
// none), and decodes a 2xx reply into out.
func call(ctx context.Context, c *http.Client, u, token string, body, out any) (int, error) {
	return callErr(ctx, c, u, token, body, out, nil)
}

// continuation reads how session continues: from control's record through
// the History (history.go), or this runner's store when there is none.
func (r *Runner) continuation(session string) (store.Continuation, error) {
	if r.hist != nil {
		return r.hist.Continuation(session)
	}
	return r.cfg.Store.Continuation(session)
}

// callErr is call that also decodes an error reply into errOut.
// wireJSON is the rule a message to control is matched by: every string
// value, no key.
var wireJSON = &redact.JSONRule{}

func callErr(ctx context.Context, c *http.Client, u, token string, body, out, errOut any) (int, error) {
	return callLimit(ctx, c, u, token, body, out, errOut, 8<<20)
}

// callLimit is callErr reading at most limit bytes of the reply.
func callLimit(ctx context.Context, c *http.Client, u, token string, body, out, errOut any, limit int64) (int, error) {
	method, rd := http.MethodGet, io.Reader(nil)
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		// Everything a runner sends control leaves this process here: every
		// credential this runner handled is hidden in it (redact.Known), as in
		// its own record. Control never learns the value; only its place.
		// Every string value is matched, never a key: a message here is the
		// runner protocol's, not an event, so the event's own fields mean
		// nothing in it (a finish's result holds a command's output).
		b, _ = redact.Known.HideJSON(b, wireJSON)
		method, rd = http.MethodPost, bytes.NewReader(b)
	} else if out == nil {
		method = http.MethodPost // a POST with no body, such as a stop
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, unsent(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 && !jobs.FromControl(resp.Header) {
		// A status control did not send (a proxy's 404 or 502 while
		// control's container restarts) is no answer from control, never a
		// refusal, a stale attempt or control's own failure: every caller
		// waits it out as it does a dropped connection (Fable 2026-12-23: a
		// proxy's 404 to a heartbeat stopped a running turn). A 2xx is
		// read as it is: no proxy makes one up, and a control before 0.7.2
		// marks nothing, so its answers still stand.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		if resp.StatusCode == http.StatusRequestEntityTooLarge {
			// One status is read, for one purpose: a proxy with a body
			// limit (nginx's default is 1 MB) answers 413 for good, so the
			// runner sends less (send, deliver). It is still no answer from
			// control (errTooLarge is errNotControl), and ends nothing.
			return 0, errTooLarge
		}
		return 0, errNotControl
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		if timedOut(err) {
			return resp.StatusCode, errReplyTimedOut
		}
		return resp.StatusCode, errReplyUnread
	}
	if resp.StatusCode/100 == 2 {
		if out != nil && len(b) > 0 {
			if err := json.Unmarshal(b, out); err != nil {
				return resp.StatusCode, errReplyNotJSON
			}
		}
	} else if errOut != nil {
		_ = json.Unmarshal(b, errOut)
	}
	return resp.StatusCode, nil
}

// What a call to control (callLimit) answers when it gets no reply it can
// use. Each is fixed wording, never Go's own error text, which can quote a
// header; a caller tells them apart with errors.Is.
var (
	errUnsent        = errors.New("runner: the request could not be sent")
	errTimedOut      = errors.New("runner: the request could not be sent: control did not answer in time")
	errRefused       = errors.New("runner: the request could not be sent: control refused the connection")
	errStopped       = errors.New("runner: the request could not be sent: the runner stopped waiting")
	errReplyTimedOut = errors.New("runner: the reply could not be read: control did not finish it in time")
	errReplyUnread   = errors.New("runner: the reply could not be read")
	errReplyNotJSON  = errors.New("runner: the reply is not the expected JSON")
	errNotControl    = errors.New("runner: the reply did not come from control")
	// errTooLarge: a proxy, not control, refused the body as too large
	// (413). errors.Is reads it as errNotControl too.
	errTooLarge = fmt.Errorf("runner: a proxy refused the body as too large: %w", errNotControl)
)

// unsent names why a request got no reply, as one of callLimit's errors.
func unsent(err error) error {
	var op *net.OpError
	switch {
	case errors.As(err, &op) && op.Op == "dial" && !errors.Is(err, syscall.ECONNREFUSED):
		// No connection was made: control is away, or a firewall drops
		// the packets, not slow to answer.
		return errUnsent
	case timedOut(err):
		return errTimedOut
	case errors.Is(err, syscall.ECONNREFUSED):
		return errRefused
	case errors.Is(err, context.Canceled):
		return errStopped
	}
	return errUnsent
}

// timedOut says err is a deadline passing: the client's timeout, or its
// context's deadline.
func timedOut(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}

// askFailed is a fixed line, for a log, of why a call to control got no
// reply it could use (callLimit's error err).
func askFailed(err error) string {
	switch {
	case errors.Is(err, errTimedOut), errors.Is(err, errReplyTimedOut):
		return "control did not answer in time"
	case errors.Is(err, errRefused):
		return "control refused the connection"
	case errors.Is(err, errStopped):
		return "the runner stopped waiting for control"
	case errors.Is(err, errReplyUnread), errors.Is(err, errReplyNotJSON):
		return "control's reply could not be read"
	case errors.Is(err, errUnsent):
		return "control could not be reached"
	}
	return "control could not be asked"
}

// freeze is isolation.Freeze, which a test may hold up to see that a slow
// checkpoint holds nothing else up.
var freeze = isolation.Freeze

// pick is isolation.Pick: how a new copy of a folder is made. A test that
// needs what only the copy backend does (a discard, an update) on every
// platform sets it to that backend (pinCopy).
var pick = isolation.Pick
