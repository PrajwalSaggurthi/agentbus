// Package jobs is the runner protocol, under /api/v0/runner/: how runners,
// one on each machine, take jobs from control and report them. The client API (package
// api) makes and reads the jobs; this package never answers a client.
//
// Two tokens:
//   - the enrollment token (Config.EnrollToken): POST /api/v0/runner/register only,
//     and once: the first enroll that adds a runner spends it. agentbus up
//     makes it at each start for its built-in runner and never writes it;
//     every other machine joins by agentbus login (login.go).
//   - a runner token, made when a runner registers or signs in and returned
//     once: every other call, for its own runner and the attempts it holds,
//     and only once its runner exists (a sign-in the person approved) and is
//     not removed.
//
// POST /api/v0/runner/login takes no token: anyone who reaches control may
// ask to sign a machine in, and the person decides.
//
// An API key is not taken here, nor known: the turn tokens control signs
// for runners' turns are keyed by control's turn keys (Config.TurnKeys,
// tokens.go), which the data folder keeps apart from it.
//
// Tokens are compared by their SHA-256. A runner token is kept only as its
// hash. Error replies use fixed wording and never quote the request.
//
// What the route descriptions (/api/v0/runner/openapi.json) leave to this
// comment:
//
// The model relay (relay.go). A runner that holds no secret sends each model
// call of its agent to /relay/<anthropic|chatgpt|cloudcode|openrouter|
// key-<harness>>/..., with the attempt's stand-in as its credential (as
// Authorization: Bearer, or in X-Goog-Api-Key for agy on a Gemini API key).
// The relay checks it, adds the real credential, and records the call as a
// gateway on the agent's machine does. The runner's gateway names each call
// in the X-Agentbus-Exchange header, and the relay records the call under
// that name, so a tool.refused the runner sends names the same call. The
// relay ignores a name of another session's call, of another turn's, or of
// its own, and the header never reaches a vendor. A call with no current
// attempt's stand-in is refused (401) and recorded nowhere. A call the relay
// refuses (403, 503) is recorded with the refusal as its reply. A vendor it
// cannot reach or read answers 502 with {"error": "control could not reach
// the model's vendor: <what happened>; cause: <one word>"}, is recorded as a
// failed model.responded, and the service log gets one
// gateway.upstream_failed line, never a header, a token or a body. A reply
// cut off before its end is recorded with "the reply was cut off" in its
// error, and a request cut off before it arrived whole with "the request did
// not reach control whole, so no vendor got it". A credential goes only on a
// call the vendor's adapter records (Calls in package adapter: method, path,
// and the query keys and values it reads), on the relay and on a gateway of
// agentbus up alike; any other is answered 403, gets no credential, reaches
// no vendor, and is recorded as call.refused with the call (method and path,
// never the query) and why. A reply in a format the adapter does not read (a
// Content-Type it does not list, such as application/x-protobuf) is not
// passed on: the agent gets 502, and a call.refused says why. A runner's own
// gateway takes a call only on the path of a turn it runs now, carrying that
// turn's stand-in; any other is refused (401, or 403 for another turn's)
// before it is recorded or sent on.
//
// One program per machine. A runner reports its machine's id as
// capabilities.machine and holds that machine's folders, by reference. A job
// that names a machine (spec.machine) goes to that machine's runner and no
// other, so a session runs on the machine that holds its folder for its
// whole life: its copy is made there, its turns run there, its changes are
// applied there, and a next job of a session goes to a runner of the
// machine that holds its copy, whichever sign-in it runs under. The one
// exception keeps a session made before 0.5 going: a session whose first turn
// another machine's runner built from a snapshot stays with that machine, and its applies still go to the folder's machine. Each harness of
// capabilities.harnesses may carry models and models_at: the model names the
// harness's own cache held after the runner's latest turn of it. The built-in
// runner of agentbus up is agentbus runner started by up as a process of its
// own, in a session of its own, so stopping up leaves it and its turns
// running; it works in up's data folder and keeps apart only its own record
// and log. It leaves on its own when no agent of its runs and control does
// not answer, and when up is started from another build once its running
// jobs have ended; it takes no new job meanwhile. A runner in a Lima VM
// reaches the Mac's loopback as host.lima.internal, so start the service with
// -host host.lima.internal.
//
// Blobs. A runner reads only its own jobs' blobs: those reached from the jobs
// of each session it holds an attempt of that has not ended or ended in the
// last 10 minutes, and from its own jobs of no session (snapshots, changesets
// and the files they name). Any other gets 403 "this runner holds no job that
// reads this blob", held or not; sending blobs and asking which are missing
// are not limited. Every runner keeps its own store in its data folder
// (blob-cache/), a cache of the server's, and sends only what the server
// lacks: blobs under 1 MiB a pack at a time, four packs at once, and a bigger
// one alone by PUT. The server keeps every blob that a snapshot or a
// changeset of an open session reaches; once a session closes it sweeps (also
// at start and every hour) and removes each blob nothing reaches that is
// older than an hour, counting a blob just sent as new.
package jobs

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"github.com/staysup/agentbus/agents"
	"github.com/staysup/agentbus/tokenshape"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/staysup/agentbus/blobs"
	"github.com/staysup/agentbus/cost"
	"github.com/staysup/agentbus/credentials"
	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/harness"
	"github.com/staysup/agentbus/packages"
	"github.com/staysup/agentbus/queue"
	"github.com/staysup/agentbus/redact"
	"github.com/staysup/agentbus/settings"
	"github.com/staysup/agentbus/store"
	"github.com/staysup/agentbus/workspace"
)

// The protocol's timings.
const (
	// Lease is how long an attempt is held without a heartbeat.
	Lease = 30 * time.Second
	// Heartbeat is how often a runner should send one, so a cancel, and so
	// a stop of a turn, is heard within about this long.
	Heartbeat = 2 * time.Second
	// MaxWait bounds a take's long poll.
	MaxWait = 30 * time.Second
	// MaxBody bounds a request body. A prompt can be 256 KiB.
	MaxBody = 2 << 20
	// MaxCapacity bounds the capacity an older runner sends, which control
	// ignores since 0.6.11: turns at once is the machine's row's
	// (queue/atonce.go).
	MaxCapacity = 64
	// MaxBatch bounds one events batch.
	MaxBatch = 500
)

// ProtocolVersion is the runner protocol this server speaks. 2: the routes
// under /api/v0/runner/, and a job's turn named when the job is made. 3: the
// relay records every model call it carries, so a runner that holds no
// secret sends none of them (relay.go). Every register and every take names
// it, and a runner of another version is refused, so a runner and a server
// of different builds never both record a call, or both leave it out. 4: one
// runner per machine holds that machine's folders, takes their folder jobs
// with take's folders, and is the only runner of a job that names its
// machine; agentbus connector is retired. 5: -gateway local is retired, so
// every runner holds no secret and gets its agents' credentials from control;
// the runner sends no model calls of its own (the relay records every call),
// and POST /api/v0/runner/attempts/{id}/calls is gone. A runner of protocol 4
// (which an old -gateway local binary speaks) is refused at register and take,
// before any turn, not with a 404 when it tries to send calls mid-turn. 6:
// a take names its lane (folders, delegated or interactive) in place of
// folders, and the runner runs every job it takes; control counts each lane's
// places (queue/lanes.go), so the person's own turns never wait for delegated
// work. A runner of protocol 5 runs a fixed number of takes at once, which
// would put back the limit it no longer knows, so it is refused. 7: a job's
// workspace says whether its copy was closed since it was last used
// (copy_closed); a runner never makes a copy again under an id whose copy the
// record holds open, and fails the turn instead (#197). A runner of protocol 6
// would remake a missing copy, and one of 7 under a control of 6 would refuse
// every turn after a close, so each is refused. 8: a turn job says whether
// AgentBus made its session (made), and the runner's engine ends a turn of a
// session it did not make, with no resume id, failed with its reason. A
// runner of 7 would run that turn with no history and say nothing, and one
// of 8 under a control of 7 would read every session as not made, so each is
// refused. 9: a runner's report (queue/report.go). Its heartbeat names a
// report generation and sends the whole report, each as a new generation,
// only when it changed, when control asks, or every queue.ReportEvery probe
// intervals; control takes a report only when it is newer than its own, and
// stamps
// when it last heard the generation stands, and reads the report unknown
// once that is queue.StaleAfter intervals old. Each CLI row says installed
// and a login of yes, no or unknown (harnesses became clis), named from
// the registry or CUSTOM_. Control hands out the probe interval. A runner
// of 8 is refused at register and take; its heartbeat keeps it seen, and
// control keeps the refusal on its row (queue.RunnerRefused), so a page
// can say the machine runs an older AgentBus. 10: a runner sends the kept
// request and reply bodies of a turn on its tool's own login with the
// turn's events (RecordBatch.Calls and Replies, through the outbox), so
// control's record holds them as it holds a relayed call's. A runner of 9
// would leave every plan turn's calls with no body on control, and one of
// 10 under a control of 9 would have every batch with a body refused for
// its unknown fields, so each is refused. 11: the report's shape is the
// machine's own decisions (DESIGN_0_6_11 3.0): its inventory names its
// default turns at once, which control no longer works out from its CPUs;
// copies says whether it can mount an overlay and why not; each folder row
// names the method a new copy of it gets (method, fallback); isolation is
// retired. A runner of 10 reports no default, so its machine would run no
// delegated turn, and one of 11 under a control of 10 would be refused for
// keys that control does not know; each is refused, and control keeps the
// refusal on its row. 12: a clis row may say login ineligible (the vendor
// refuses the account logged in there), and carry the plan usage its status
// command printed (plan), which control records as plan.usage of the
// runner (recordPlans); each folder row names when a job last used the
// folder (used) and whether it is missing (missing), and a folder unused
// for 30 days is left out (folders.List). A runner of 11 says nothing of
// these and would list every folder it ever held, and one of 12 under a
// control of 11 would be refused for the keys it does not know; each is
// refused, and control keeps the refusal on its row. 13: a runner claims a
// message's note before a call carries it (notes/claim), and an attempt's
// start and heartbeat name the protocol; a turn's finish
// names the notes the turn was given (notes), which control marks delivered
// as it ends the job, and a note carries the message it holds and who sent
// it (from, message), which the runner names in the text the agent gets. A
// runner of 12 names none, so a message given as a note could also run, and
// one of 13 under a control of 12 would have its finish refused for a key
// that control does not know; each is refused. 14: a call manifest sends its
// top split (CallManifest.TopParts), so control keeps the top once and a
// large value it holds is not sent again. Control still takes a runner of
// 13 (MinProtocol): its manifest names the whole top, which control reads
// as before, and nothing else differs. A runner of 14 under a control of 13
// is refused, as that control would refuse each of its call bodies. 15: a
// runner reads its sessions' history from control (history.go: POST
// .../attempts/{id}/read), and removes a finished turn from its own store once
// control says it lacks nothing of it (POST /api/v0/runner/record/held).
// Control's register and heartbeat answers name its protocol, and a runner
// removes nothing, and reads its own store as before, under a control that
// names none or one below 15. Control still takes runners of 13 and 14: they
// never call the two routes and keep their own stores. 16: a report may carry
// storage (queue.StorageReport), what the runner's own folder holds by kind
// and the free space on its disk. A runner sends it only to a control whose
// answers name 16 or more, so a runner of 16 under a control of 15 is not
// refused for the key; control still takes runners of 13 to 15, which send
// none. 17: storage carries how the disk stands against the runner's marks
// (state, taking, why, freed_bytes, outside_bytes), and control hands no
// turn to a runner whose report says taking is false
// (queue.StorageReport.TakesTurns). A runner sends storage only to a control
// whose answers name 17 or more, so a runner of 17 under a control of 16 is
// not refused for the new keys; it reports no storage there, and its turns
// are not held back. Control still takes runners of 13 to 16, whose reports
// say nothing of taking: they take turns. 18: a report may carry logins
// (queue.HomeLogin), each agent home on the machine, whether it is signed
// in on a login of its own, and the tool's own line that signs it in, which
// control reads when a turn of that agent starts (loginOf); a beat says when
// it carried a probe of the homes (homes_probed); and an attempt says which
// login its turn runs on (home_login). A runner sends logins only to a
// control whose answers name 18 or more, so a runner of 18 under a control
// of 17 is not refused for the key; control still takes runners of 13 to
// 17, which send none. 19: a record batch may carry one event too big for a
// batch in parts (RecordBatch.EventPiece, EventParts), of any turn, and a
// runner may send record.left_out for an event bigger than MaxEventBytes. A
// runner of 19 never works under a control of 18: control refuses a runner
// protocol newer than its own at the take (speaks), and a runner refuses a
// control older than itself (runner's refuseControl). So a runner sends them
// to every control it works under, with no check of control's protocol.
const ProtocolVersion = 19

// MinProtocol is the oldest runner protocol control takes. A runner of
// MinProtocol to ProtocolVersion speaks the same routes and fields; only
// what a body piece holds differs, and control reads both.
const MinProtocol = 13

// speaks says control takes a runner of protocol p.
func speaks(p int) bool { return p >= MinProtocol && p <= ProtocolVersion }

// Config is what the server needs.
type Config struct {
	Queue       *queue.Queue
	TurnKeys    TurnKeys // sign runners' turn tokens and seal their stand-ins (tokens.go)
	EnrollToken string   // adds one runner, once (enroll)
	// Version is control's release, such as 0.6.0. It is told to a runner when
	// it enrolls, so a runner newer than control refuses to start (upgrade
	// control first). Empty is not told, and the runner skips the check.
	Version string
	// Lease and Heartbeat override the defaults, for tests. Zero keeps them.
	Lease, Heartbeat, MaxWait time.Duration
	// ProbeEvery is the probe interval control gives each runner, which its
	// report's age is read in (queue.StaleAfter). Zero is
	// harness.ProbeEvery; a test sets less.
	ProbeEvery time.Duration
	// Agents are the saved agents a job's spec.agent names. Nil takes
	// spec.agent as a harness name, as before saved agents.
	Agents *agents.Store
	// Packages are those of this release: the one an agent was made from says
	// how to install what it needs. Nil has none.
	Packages *packages.Set
	// Settings are the policy and the instructions a runner reads for each
	// turn (GET /api/v0/runner/settings). Nil sends the defaults.
	Settings settings.Store
	// Blobs is the control plane's blob store (blobs.go). Nil keeps none.
	Blobs interface {
		blobs.Source
		blobs.Sink
		Size(h string) (int64, error)
	}
	// Record is the control plane's record: a runner's turn is sent to it
	// at the turn's end (record.go). Nil: none is kept.
	Record Recorder
	// History answers a runner's reads of its session's history and of
	// what control lacks of a turn it ran (history.go). Nil: 404.
	History HistoryReader
	// Sweeper cleans Blobs; a closed session asks it for a sweep. Nil:
	// none.
	Sweeper *Sweeper
	// Relay is where control sends runners' model calls, by the name in
	// their path (relay.go), each with its key (Upstream.Key) from Secrets.
	// Nil: no relay.
	Relay map[string]Upstream
	// Secrets is control's secret store, which sends each relayed call with
	// its key on it (credentials.Call). Nil: no call gets a key.
	Secrets credentials.Store
}

// Server is the http.Handler.
type Server struct {
	cfg Config
	// enrol is the enrollment token's hash. It adds one runner: the
	// first enroll that adds a runner spends it (spent), and every later
	// one is refused, whoever holds the token.
	enrolMu  sync.Mutex
	enrol    [32]byte
	spent    bool
	tokenKey [32]byte    // signs runners' turn tokens (tokens.go)
	sealer   cipher.AEAD // seals their stand-in credentials (tokens.go)
	mux      *http.ServeMux
	reads    readScopes // what each runner may read (blobscope.go)
	// prices is control's price table: every call a runner sends is priced
	// by it (record.go), never by the runner's own.
	prices *cost.Table
	fin    *finisher   // control's one ender of jobs, with a record (finisher.go)
	parts  partUploads // pieces being joined from a runner's parts (parts.go)
	joins  eventJoins  // events being joined from a runner's parts (eventjoin.go)
	// lost closes lost turns in the record, for the sweep and a take
	// (CloseLost). lostMu is held for a look of it, and while the record
	// route stores a run's start.
	lostMu sync.Mutex
	lost   LostCloser
	// checked and storing, when set, are a test's hooks in the record route,
	// to lose the turn in between: checked runs after the attempt check,
	// storing right before the batch is stored.
	checked, storing func()
	// Logf writes one line to the service log for each runner that
	// enrolls. Set before serving; nil: none.
	Logf func(format string, args ...any)
}

// New returns the jobs.
func New(cfg Config) (*Server, error) {
	if cfg.Queue == nil || cfg.TurnKeys.zero() || cfg.EnrollToken == "" {
		return nil, errors.New("server: a queue, the turn keys and the enrollment token are required")
	}
	for name, up := range cfg.Relay {
		if len(up.Gateways) == 0 {
			return nil, errors.New("server: the relay " + name + " has no gateway to record its calls")
		}
	}
	if cfg.Lease == 0 {
		cfg.Lease = Lease
	}
	if cfg.Heartbeat == 0 {
		cfg.Heartbeat = Heartbeat
	}
	if cfg.MaxWait == 0 {
		cfg.MaxWait = MaxWait
	}
	if cfg.ProbeEvery == 0 {
		cfg.ProbeEvery = harness.ProbeEvery
	}
	if cfg.Record != nil {
		// The queue reads the changes a turn's review and asked result
		// describe from the record, where the finish moves them.
		rec := cfg.Record
		cfg.Queue.ReadChangesWith(func(j queue.Job) (*workspace.Changes, error) {
			c, err := Changes(rec, j)
			return WorkspaceChanges(c), err
		})
		// The queue reads a review's author reply and an asked result's reply
		// from the record, where the turn's reply lives once, in place of a
		// copy in the result.
		cfg.Queue.ReadReplyWith(func(session, turn string) (string, error) {
			_, reply, _, err := rec.TurnText(session, turn)
			return reply, err
		})
		// How long a turn ran is the record's, from its start to its end, as
		// GET /api/v0/turns/{id} shows them: the queue reads it there for a
		// command line's delivered result.
		cfg.Queue.ReadSpanWith(func(session, turn string) (time.Time, time.Time, bool, error) {
			list, err := rec.Turns(store.TurnQuery{Session: session, Turn: turn, Limit: 1})
			if err != nil || len(list.Turns) == 0 || list.Turns[0].Ended == nil {
				return time.Time{}, time.Time{}, false, err
			}
			t := list.Turns[0]
			return t.Started, *t.Ended, true, nil
		})
		// What is applied and what is appliable is the record's: the queue
		// reads it there, never from its own job rows.
		cfg.Queue.ReadAppliedWith(rec.Applied)
		// What a request tree has cost is the record's, by its turns: the
		// queue's cost cap reads it there when it makes a job.
		cfg.Queue.ReadCostWith(rec.CostOfTurns)
		// Whether a workspace was used since the event that queued its
		// put-away is the record's too (queue/putaway.go).
		cfg.Queue.ReadActivityWith(rec.WorkspaceUsedAfter)
		// Whether AgentBus made a session is in control's record alone: the
		// queue reads it there for every turn job it makes in a session.
		cfg.Queue.ReadMadeWith(rec.Made)
		// A turn asked for in an archived session brings it back
		// (lifecycle.go).
		if lr, ok := rec.(LifecycleRecord); ok {
			(&Lifecycle{Queue: cfg.Queue, Record: lr, Settings: cfg.Settings}).Install()
		}
	}
	// Whether putting copies away is on is read when a put-away comes due,
	// so turning it off holds for one already queued. Installed here, before
	// anything serves, so a runner reconnecting at control's start never meets
	// a due put-away without it. No settings, or a policy that cannot be
	// read, is off: nothing is put away on a guess.
	putAwaySettings := cfg.Settings
	// A turn of asked work whose vendor could not be reached is continued
	// under the policy's caps as they are then (queue/retry.go).
	cfg.Queue.ReadRetryLimitsWith(func() (queue.Limits, error) {
		if putAwaySettings == nil {
			return queue.Limits{}, errors.New("jobs: no settings")
		}
		p, _, err := putAwaySettings.Policy()
		if err != nil {
			return queue.Limits{}, err
		}
		if p.Limits.MaxCostUSDPerTree == nil {
			return queue.Limits{}, nil
		}
		return queue.Limits{MaxCostUSD: *p.Limits.MaxCostUSDPerTree}, nil
	})
	// A turn an agent or AgentBus starts is made with the policy's time
	// limit as it is then (queue/timelimit.go). No settings is no limit; a
	// policy that cannot be read makes no turn on a guess.
	cfg.Queue.ReadTurnLimitWith(func() (int64, error) {
		if putAwaySettings == nil {
			return 0, nil
		}
		p, _, err := putAwaySettings.Policy()
		if err != nil {
			return 0, err
		}
		return p.AgentTurnLimit(), nil
	})
	cfg.Queue.ReadPutAwayWith(func() bool {
		if putAwaySettings == nil {
			return false
		}
		p, _, err := putAwaySettings.Policy()
		if err != nil {
			return false
		}
		_, on := p.PutAwayAfter()
		return on
	})
	s := &Server{cfg: cfg, enrol: sha256.Sum256([]byte(cfg.EnrollToken)), mux: http.NewServeMux(), prices: cost.Default(),
		tokenKey: cfg.TurnKeys.Turn, sealer: standInSealer(cfg.TurnKeys.StandIn)}
	if cfg.Record != nil {
		s.fin = newFinisher(cfg.Queue, cfg.Record)
	}
	s.mux.HandleFunc("POST /api/v0/runner/register", s.enroll)
	s.mux.HandleFunc("POST /api/v0/runner/login", s.loginStart)
	s.mux.HandleFunc("GET /api/v0/runner/login", s.loginState)
	s.mux.HandleFunc("DELETE /api/v0/runner/login", s.loginWithdraw)
	s.mux.HandleFunc("POST /api/v0/runner/removed", s.runner(s.removed))
	s.mux.HandleFunc("POST /api/v0/runner/ended", s.runner(s.ended))
	s.mux.HandleFunc("POST /api/v0/runner/heartbeat", s.runner(s.runnerBeat))
	s.mux.HandleFunc("GET /api/v0/runner/settings", s.runner(s.runnerSettings))
	s.mux.HandleFunc("POST /api/v0/runner/take", s.runner(s.take))
	s.mux.HandleFunc("POST /api/v0/runner/attempts/{id}/start", s.runner(s.start))
	s.mux.HandleFunc("POST /api/v0/runner/attempts/{id}/heartbeat", s.runner(s.heartbeat))
	s.mux.HandleFunc("POST /api/v0/runner/attempts/{id}/events", s.runner(s.events))
	s.mux.HandleFunc("POST /api/v0/runner/attempts/{id}/finish", s.runner(s.finish))
	s.mux.HandleFunc("POST /api/v0/runner/attempts/{id}/notes/claim", s.runner(s.claimNotes))
	s.mux.HandleFunc("POST /api/v0/runner/attempts/{id}/record", s.runner(s.record))
	s.mux.HandleFunc("GET /api/v0/runner/attempts/{id}/decision", s.runner(s.decision))
	s.mux.HandleFunc("POST /api/v0/runner/attempts/{id}/read", s.runner(s.read))
	s.mux.HandleFunc("POST /api/v0/runner/record/held", s.runner(s.held))
	s.mux.HandleFunc("POST /api/v0/runner/blobs", s.runner(s.blobsMissing))
	s.mux.HandleFunc("POST /api/v0/runner/packs", s.runner(s.blobPack))
	s.mux.HandleFunc("POST /api/v0/runner/packs/fetch", s.runner(s.blobFetch))
	s.mux.HandleFunc("PUT /api/v0/runner/blobs/{id}", s.runner(s.blobPut))
	s.mux.HandleFunc("GET /api/v0/runner/blobs/{id}", s.runner(s.blobGet))
	if rec := cfg.Record; rec != nil {
		// A delivery an on refused, such as one past a cap, is the record's
		// too, so the person sees why a result never came.
		cfg.Queue.ReportRefusedWith(func(on, session string, work queue.Job, why string) {
			e := event.Event{ID: "dr_" + on + "_" + work.Turn, Kind: event.DeliveryRefused, Time: time.Now().UTC(),
				Session: session, Error: why, Origin: &event.Origin{Kind: event.OriginResult, Session: queue.ResultSession(work), Turn: work.Turn}}
			if _, err := rec.AppendOnce(e); err != nil && s.Logf != nil {
				s.Logf("store.error what=%s", event.DeliveryRefused)
			}
		})
	}
	return s, nil
}

// CloseSession closes a session: it takes no more jobs, and its runner
// removes its copy and its home. A session with a job that has not ended is
// refused (queue.ErrSessionBusy).
func (s *Server) CloseSession(session string) (queue.Workspace, error) {
	// Deprecated (B14): the close path is keyed by the copy, which is the
	// workspace id; a migrated session is its own workspace. Nothing calls this
	// now. The session-to-workspace step goes through the one door (CopyKey).
	ws, err := s.cfg.Queue.CloseSession(queue.DefaultTeam, queue.CopyKey("", session))
	if err == nil {
		s.cfg.Sweeper.Kick() // its blobs may go now
	}
	return ws, err
}

// ReplyHeader, set to ReplyControl on every reply of the runner protocol, says
// control itself sent it. A runner reads a status as control's only when its
// reply carries it (FromControl): a proxy in front of control answers 404,
// 502 or 503 while control restarts, and such a reply is no answer, waited
// out, never a refusal or a stale attempt that ends work (runner/await.go,
// runner.callLimit, blobs.Client.Answered). It carries no sign-in, and a
// runner reads only whether it is there.
const (
	ReplyHeader  = "X-Agentbus-Reply"
	ReplyControl = "control"
)

// FromControl says whether a reply with header h came from control itself
// (ReplyHeader). A control before 0.7.2 marks nothing.
func FromControl(h http.Header) bool { return h.Get(ReplyHeader) == ReplyControl }

// ServeHTTP serves the runner protocol. The API in front of
// it (package api) has already checked the Host, answered CORS and bounded
// the body; this checks the tokens.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(ReplyHeader, ReplyControl)
	limit := int64(MaxBody)
	if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, BlobPath) {
		limit = blobs.MaxBlob
	} else if r.URL.Path == PackPath {
		limit = blobs.MaxPackBody
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if _, pattern := s.mux.Handler(r); pattern == "" {
		fail(w, http.StatusNotFound, "no such API path")
		return
	}
	s.mux.ServeHTTP(w, r)
}

// JobError is every error reply.
type JobError struct {
	Error string `json:"error"`
	// Stale says the attempt is no longer current: the runner must stop
	// its work and not retry.
	Stale bool `json:"stale,omitempty"`
	// Next, on a gap in an events batch, is the sequence number to send.
	Next int64 `json:"next,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) { writeJSON(w, status, JobError{Error: msg}) }

func bearer(r *http.Request) (string, bool) {
	return strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func same(tok string, want [32]byte) bool {
	sum := sha256.Sum256([]byte(tok))
	return subtle.ConstantTimeCompare(sum[:], want[:]) == 1
}

// runner admits a runner token, and hands the handler its runner.
func (s *Server) runner(h func(http.ResponseWriter, *http.Request, queue.Runner)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearer(r)
		if !ok || tok == "" {
			fail(w, http.StatusUnauthorized, "a runner token is required")
			return
		}
		rn, err := s.runnerByToken(tok)
		if errors.Is(err, queue.ErrNotFound) {
			fail(w, http.StatusUnauthorized, "a runner token is required")
			return
		}
		if err != nil {
			s.internal(w)
			return
		}
		h(w, r, rn)
	}
}

// runnerByToken is the runner whose token tok is. A token that names one is
// a known value of control's from then on (knownToken): after a
// restart, control learns each runner's token again at its next call.
func (s *Server) runnerByToken(tok string) (queue.Runner, error) {
	rn, err := s.cfg.Queue.RunnerByToken(queue.HashToken(tok))
	if err == nil {
		knownToken(tok)
	}
	return rn, err
}

// knownToken is the one way a token of control's own becomes a known value,
// never forgotten (redact.Known): when control mints it -- a runner's token,
// a turn's token and stand-in, a listing's token -- and whenever it accepts
// one, so after a restart control learns a token again at its next use.
// Control keeps only a runner token's hash, and turn tokens and stand-ins it
// checks by signature.
func knownToken(tok string) { redact.Known.Pin(tok) }

func (s *Server) internal(w http.ResponseWriter) {
	fail(w, http.StatusInternalServerError, "the queue could not be read or written")
}

// decode reads one JSON object with known fields only.
func decode(r *http.Request, v any) bool {
	return decodeFrom(r.Body, v)
}

func decodeFrom(rd io.Reader, v any) bool {
	d := json.NewDecoder(rd)
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return false
	}
	_, err := d.Token()
	return errors.Is(err, io.EOF)
}

// decodeRunner reads a runner's body, which names the runner protocol it
// speaks, and decodes it strictly only when control takes it (speaks): the
// body of another protocol has that protocol's fields, and its refusal must
// say the protocol, not the shape. ok is false for a body that is not one
// JSON object of this protocol's fields.
func decodeRunner(r *http.Request, v any) (protocol int, ok bool) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return 0, false
	}
	// A pointer, so null (which decodes into a struct with no error) is
	// refused, not read as protocol 0.
	var p *struct {
		Protocol int `json:"protocol"`
	}
	if json.Unmarshal(b, &p) != nil || p == nil {
		return 0, false
	}
	if !speaks(p.Protocol) {
		return p.Protocol, true
	}
	return p.Protocol, decodeFrom(bytes.NewReader(b), v)
}

// refuseProtocol answers a runner of another protocol, and keeps the
// refusal on rn's row when its protocol is older, so a page can say so
// (queue.RunnerRefused). A newer one is refused only: the runner of a
// release already refuses a control older than itself.
func (s *Server) refuseProtocol(w http.ResponseWriter, rn queue.Runner, protocol int) {
	if protocol < MinProtocol {
		if err := s.cfg.Queue.RunnerRefused(rn.ID, protocol); err != nil {
			s.internal(w)
			return
		}
	}
	fail(w, http.StatusBadRequest, protocolWhy)
}

// queueError answers a queue error from a runner's call.
func (s *Server) queueError(w http.ResponseWriter, err error) {
	var gap *queue.GapError
	switch {
	case errors.Is(err, queue.ErrNotFound):
		fail(w, http.StatusNotFound, "no such attempt for this runner")
	case errors.Is(err, queue.ErrStale):
		writeJSON(w, http.StatusConflict, JobError{Error: "this attempt is no longer current: stop its work", Stale: true})
	case errors.Is(err, queue.ErrFinishConflict):
		fail(w, http.StatusConflict, "this attempt already finished with another result")
	case errors.Is(err, queue.ErrBadState):
		fail(w, http.StatusBadRequest, "status must be finished, failed or cancelled")
	case errors.As(err, &gap):
		writeJSON(w, http.StatusConflict, JobError{Error: "the batch starts after the next expected sequence number", Next: gap.Next})
	default:
		s.internal(w)
	}
}

// directFolder names, on a turn job of a direct workspace that has no copy
// row yet, the workspace's folder by its reference, from control's record:
// the runner reads a turn's place from its job, never from its own store,
// which keeps no workspace.created and removes what control holds (protocol
// 15). A workspace of several folders, a copy's, or one the record lacks is
// left as it was. One made before references gets its folder's path.
func (s *Server) directFolder(j *queue.Job) {
	if j.Kind != queue.KindTurn || j.Workspace != nil || j.Spec.Workspace == "" || s.cfg.Record == nil {
		return
	}
	ws, found, err := s.cfg.Record.Workspace(j.Spec.Workspace)
	if err != nil || !found || ws.Sandbox || (ws.FolderRef == "" && ws.Folder == "") {
		return
	}
	// A workspace made before folder references names its folder by path
	// only; the job carries that path as such a workspace's row does
	// (queue.Workspace Folder).
	j.Workspace = &queue.Workspace{Session: string(j.Spec.Workspace), Kind: queue.WorkspaceFolder, FolderRef: ws.FolderRef, Folder: ws.Folder}
}

// EndedAsk is the body of POST /api/v0/runner/ended: the turn ids (t_, or a
// command's c_) the runner found on processes still running on its machine
// (proctag), at most queue.MaxSweepTurns.
type EndedAsk struct {
	Turns []string `json:"turns"`
}

// EndedReply answers which of the turns asked about have ended on this
// runner, by the record: it ran them and holds no live attempt of any.
type EndedReply struct {
	Ended []string `json:"ended"`
}

// ended answers a runner's process sweep: which of the turns its machine's
// processes carry have ended on it. The runner stops what still runs of
// those. A turn it did not run is never named, so it stops only its own.
func (s *Server) ended(w http.ResponseWriter, r *http.Request, rn queue.Runner) {
	var b EndedAsk
	if !decode(r, &b) || len(b.Turns) > queue.MaxSweepTurns {
		fail(w, http.StatusBadRequest, "the body must be one JSON object with turns, at most "+strconv.Itoa(queue.MaxSweepTurns)+" ids")
		return
	}
	got, err := s.cfg.Queue.EndedOn(rn.ID, b.Turns)
	if err != nil {
		s.internal(w)
		return
	}
	writeJSON(w, http.StatusOK, EndedReply{Ended: append([]string{}, got...)})
}

// RemovedReport is the body of POST /api/v0/runner/removed. Error says the
// workspace could not be removed.
type RemovedReport struct {
	Session string `json:"session"`
	Error   string `json:"error,omitempty"`
}

// RunnerBeat is the body of a runner's heartbeat: the beat, which says the
// report of generation still stands, and with capabilities the whole report
// of that generation, which replaces the one control holds. The runner adds
// 1 to its generation whenever its report changes; it sends the report then,
// when the reply asks, and every queue.ReportEvery probe intervals. Labels,
// when sent, replace the runner's.
type RunnerBeat struct {
	// Capacity is ignored since 0.6.11: turns at once is set on the
	// machine's row on control, never by a beat. A runner before it sends it.
	Capacity int      `json:"capacity,omitempty"`
	Labels   []string `json:"labels,omitempty"`
	// Protocol is the runner protocol the runner speaks: ProtocolVersion.
	Protocol int `json:"protocol"`
	// Generation is the report generation the runner holds: 1 or more with
	// capabilities, and 0 for none (a restarted runner checking the
	// identity it saved, before its first probe).
	Generation int64 `json:"generation"`
	// Probed says the beat is the first to carry a probe of the runner's
	// CLIs since it ended, whichever of the runner's loops sends it; each
	// probe is carried probed once. Only such a beat makes the report fresh
	// (reported_at): any other report replaces the report but leaves its
	// age, so a stuck CLI probe goes stale whatever else is sent.
	Probed bool `json:"probed,omitempty"`
	// HomesProbed says the same of the runner's probe of agents' homes
	// (capabilities.logins, protocol 18): only such a beat makes those rows
	// fresh (Runner.HomesReported), on their own clock, apart from the CLI
	// rows'. A runner sends it only to a control of 18 or more.
	HomesProbed  bool                `json:"homes_probed,omitempty"`
	Capabilities *queue.Capabilities `json:"capabilities,omitempty"`
}

// RunnerBeatReply is the heartbeat's answer: the runner's updated record and
// control's version. The runner fields are flat, so a runner before 0.6 reads
// its record and ignores control_version; a 0.6 runner refuses a control older
// than itself, from this on the saved-identity path as from the enroll reply.
type RunnerBeatReply struct {
	queue.Runner
	ControlVersion string `json:"control_version,omitempty"`
	// Protocol is the runner protocol control speaks (ProtocolVersion), so a
	// runner knows whether control serves its history (history.go).
	Protocol int `json:"protocol,omitempty"`
	// Generation is the report generation control holds, 0 for none. A
	// restarted runner counts on from it, so its next report is newer.
	Generation int64 `json:"generation"`
	// Report asks for the whole report: control does not hold the beat's
	// generation.
	Report bool `json:"report,omitempty"`
	// Probe asks the runner to probe again now and report.
	Probe bool `json:"probe,omitempty"`
	// ProbeMS is how often the runner probes and beats, in milliseconds.
	ProbeMS int64 `json:"probe_ms"`
}

// StaleReport is the 409 answer to a heartbeat whose generation is older than
// the one control holds: nothing of it was kept. The runner sends its report
// again as generation + 1.
type StaleReport struct {
	Error      string `json:"error"`
	Generation int64  `json:"generation"`
}

func (s *Server) runnerBeat(w http.ResponseWriter, r *http.Request, rn queue.Runner) {
	var b RunnerBeat
	protocol, ok := decodeRunner(r, &b)
	switch {
	case !ok:
		fail(w, http.StatusBadRequest, "the body must be one JSON object with protocol, generation and optionally labels and capabilities")
		return
	case protocol < MinProtocol:
		// A runner of an older build: its heartbeat still says the machine
		// is there. Before 9 a heartbeat named no protocol, so this one says
		// only that: its take, which names it, keeps the refusal on its row
		// (refuseProtocol), and a heartbeat must not clear it. Nothing of its
		// body is read.
		if err := s.cfg.Queue.RunnerSeen(rn.ID); err != nil {
			s.internal(w)
			return
		}
		writeJSON(w, http.StatusOK, RunnerBeatReply{Runner: rn, ControlVersion: s.cfg.Version, Protocol: ProtocolVersion, ProbeMS: s.cfg.ProbeEvery.Milliseconds()})
		return
	case !speaks(protocol):
		fail(w, http.StatusBadRequest, protocolWhy)
		return
	case b.Capacity < 0 || b.Capacity > MaxCapacity:
		fail(w, http.StatusBadRequest, "capacity, when sent, must be 1 to 64; it is ignored")
		return
	case b.Generation < 0 || (b.Capabilities != nil && b.Generation < 1):
		fail(w, http.StatusBadRequest, "generation must be 0 or more, and 1 or more with capabilities")
		return
	}
	if msg := checkLabels(b.Labels); msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	if b.Capabilities != nil {
		if msg := b.Capabilities.Check(); msg != "" {
			fail(w, http.StatusBadRequest, msg)
			return
		}
	}
	// The plan readings go to the record before the report is stored: once
	// a client can read the report (reported_at), the plan usage it carries
	// is readable too (found in the 0.6.14 gate: a client that read the
	// report read no plan usage). Only a report newer than the one held,
	// which RunnerBeat then takes, is recorded: a stale one's older reading
	// would read as the latest. Beats of one runner come one at a time
	// (runner.beat), so the generation rn was read with still holds.
	// A sign-in that holds no machine claims the one its report names first
	// (queue.NameMachine): a refused claim records nothing, and an accepted
	// one names the machine its readings are recorded under. A sign-in that
	// holds a machine and reports another is refused here, before its
	// readings are recorded, as RunnerBeat would refuse it.
	newer := b.Capabilities != nil && b.Generation > rn.Generation
	var named bool
	var err error
	if b.Capabilities != nil && rn.MachineID() != "" && b.Capabilities.Machine != "" && b.Capabilities.Machine != rn.MachineID() {
		err = queue.ErrMachineHeld
	} else if newer && rn.MachineID() == "" && b.Capabilities.Machine != "" {
		mid := b.Capabilities.Machine
		named, err = s.cfg.Queue.NameMachine(rn.ID, mid)
		if err == nil {
			c := queue.Capabilities{}
			if rn.Caps != nil {
				c = *rn.Caps
			}
			c.Machine = mid
			rn.Caps = &c
		}
	}
	var got queue.BeatAnswer
	if err == nil {
		if newer {
			s.recordPlans(rn, b.Capabilities)
		}
		got, err = s.cfg.Queue.RunnerBeat(rn.ID, queue.Beat{Labels: b.Labels, Generation: b.Generation, HomesProbed: b.HomesProbed,
			Report: b.Capabilities, Probed: b.Probed, ProbeEvery: s.cfg.ProbeEvery})
	}
	switch {
	case errors.Is(err, queue.ErrNotFound):
		// Retired since its token was read: another sign-in of its machine
		// was let in (queue/machines.go).
		fail(w, http.StatusUnauthorized, "this runner's sign-in was replaced: run agentbus join on this machine again")
		return
	case errors.Is(err, queue.ErrMachineHeld):
		fail(w, http.StatusBadRequest, "the report names another machine than this runner signed in as; another sign-in holds it")
		return
	case err != nil:
		s.internal(w)
		return
	}
	if got.Stale {
		writeJSON(w, http.StatusConflict, StaleReport{Error: "control holds a newer report of this runner: send the report again as a newer generation",
			Generation: got.Runner.Generation})
		return
	}
	if named || got.Named {
		// Its enroll or sign-in named no machine: it is a machine, and
		// listed, from this report on. Its runner.enrolled is told from
		// the queue (runners_named), after its request's runner.asked.
		s.enrolled(got.Runner, false)
		s.recordDue()
	}
	if got.Changed {
		s.reported(got.Runner)
	}
	writeJSON(w, http.StatusOK, RunnerBeatReply{Runner: got.Runner, ControlVersion: s.cfg.Version, Protocol: ProtocolVersion, Generation: got.Runner.Generation,
		Report: got.Ask, ProbeMS: s.cfg.ProbeEvery.Milliseconds()})
}

// runnerSettings sends a runner the policy and the instructions, read fresh,
// for the turn it is about to start: every runner follows the server's.
func (s *Server) runnerSettings(w http.ResponseWriter, r *http.Request, rn queue.Runner) {
	snap, err := s.settingsNow()
	var se *settings.Error
	switch {
	case errors.As(err, &se):
		fail(w, http.StatusServiceUnavailable, se.Error())
	case err != nil:
		fail(w, http.StatusInternalServerError, "the settings could not be read")
	default:
		writeJSON(w, http.StatusOK, snap)
	}
}

// settingsNow is control's settings, from one read, so the version names the
// policy and instructions sent. No store sends the defaults.
func (s *Server) settingsNow() (settings.RunnerSettings, error) {
	snap := settings.RunnerSettings{Permissions: settings.DefaultPolicy(), Instructions: settings.DefaultInstructions}
	st := s.cfg.Settings
	if st == nil {
		return snap, nil
	}
	got, err := settings.Read(st)
	if err != nil {
		return snap, err
	}
	return settings.RunnerSettings{Permissions: got.Policy, PermissionsVersion: got.PolicyVersion,
		Instructions: got.Instructions, InstructionsVersion: got.InstructionsVersion, SettingsVersion: got.Revision,
		Budget: got.HistoryBudget}, nil
}

// turnRules are the settings attempt a of runnerID's turn runs under, taken
// once, when it starts: control keeps the rules (settings.Keep) and pins them
// on the attempt, the whole snapshot with their version (queue.PinRules), so a
// start sent again gets what the first one took, read from the attempt and
// never from the settings as they are now, and the turn's calls to the API are
// decided by the same rules as its commands and tools (O2.4). A setting that
// cannot be used is the *settings.Error the turn is refused with.
func (s *Server) turnRules(runnerID string, j queue.Job, a queue.Attempt) (*settings.RunnerSettings, error) {
	rules, snap, err := s.cfg.Queue.Pinned(runnerID, a.ID, a.Number)
	if err != nil {
		return nil, err
	}
	if rules == "" {
		now, err := s.settingsNow()
		if err != nil {
			return nil, err
		}
		// Only a Sandbox turn runs under the person's allow and ask lists.
		// Every other turn (Copy, Direct) runs under settings.NoRules (all
		// allowed, the forbids kept), pinned as their own version, so its
		// token is decided by what the turn runs under.
		if !queue.RulesApply(j.Kind, j.Spec) {
			now.Permissions, now.PermissionsVersion = settings.NoRules(now.Permissions)
		}
		if s.cfg.Settings != nil {
			if err := settings.Keep(s.cfg.Settings, now.Permissions, now.PermissionsVersion); err != nil {
				return nil, err
			}
		}
		b, err := json.Marshal(now)
		if err != nil {
			return nil, err
		}
		if _, snap, err = s.cfg.Queue.PinRules(runnerID, a.ID, a.Number, string(now.PermissionsVersion), b); err != nil {
			return nil, err
		}
	}
	var out settings.RunnerSettings
	if len(snap) == 0 || json.Unmarshal(snap, &out) != nil {
		// An attempt pinned before control kept the whole snapshot.
		return nil, &settings.Error{Setting: settings.SettingPermissions, Where: "the rules this turn started under",
			Why: "control no longer keeps them", Fix: "Start the turn again"}
	}
	return &out, nil
}

func (s *Server) removed(w http.ResponseWriter, r *http.Request, rn queue.Runner) {
	var b RemovedReport
	if !decode(r, &b) || b.Session == "" || len(b.Error) > 1000 {
		fail(w, http.StatusBadRequest, "the body must be one JSON object with session")
		return
	}
	if err := s.cfg.Queue.Removed(rn.ID, b.Session, b.Error); errors.Is(err, queue.ErrNotFound) {
		fail(w, http.StatusNotFound, "no closed session of this runner by that id")
		return
	} else if err != nil {
		s.internal(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// EnrollRequest is the body of POST /api/v0/runner/register.
type EnrollRequest struct {
	Name   string   `json:"name"`
	Labels []string `json:"labels,omitempty"`
	// Capacity is ignored since 0.6.11 (RunnerBeat.Capacity).
	Capacity int `json:"capacity,omitempty"`
	Protocol int `json:"protocol"`
	// Capabilities: what the runner can do (queue.Capabilities). A runner
	// sends its report later, on a heartbeat, once it has probed its CLIs.
	Capabilities *queue.Capabilities `json:"capabilities,omitempty"`
}

// Enrolled is the answer: the runner, and its token, shown this once.
type Enrolled struct {
	Runner    queue.Runner `json:"runner"`
	Token     string       `json:"token"`
	Heartbeat int64        `json:"heartbeat_ms"`
	Lease     int64        `json:"lease_ms"`
	// ProbeMS is how often the runner probes and beats, in milliseconds.
	// Every heartbeat's reply says it again.
	ProbeMS int64 `json:"probe_ms"`
	// ControlVersion is control's release, for the runner to refuse a control
	// older than itself. Absent when control does not know its release.
	ControlVersion string `json:"control_version,omitempty"`
	// Protocol is the runner protocol control speaks (ProtocolVersion).
	Protocol int `json:"protocol,omitempty"`
}

// runnerTokenPrefix marks a runner token. It is the gateway's, which never
// sends a token with it to a vendor (gateway/own.go).
const runnerTokenPrefix = tokenshape.TokenPrefix

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	tok, ok := bearer(r)
	if !ok || !s.enrolOpen(tok) {
		fail(w, http.StatusUnauthorized, enrolRefused)
		return
	}
	var b EnrollRequest
	if _, ok := decodeRunner(r, &b); !ok {
		fail(w, http.StatusBadRequest, "the body must be one JSON object with name, protocol and optionally labels")
		return
	}
	if msg := s.checkEnroll(b); msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	// The token is spent before the runner is added, so two enrolls with it
	// at once add one runner. An enroll that adds none gives it back.
	if !s.spendEnrol(tok) {
		fail(w, http.StatusUnauthorized, enrolRefused)
		return
	}
	spent := sha256.Sum256([]byte(tok))
	rt := newRunnerToken()
	rn, err := s.cfg.Queue.RegisterRunner(queue.DefaultTeam, b.Name, b.Labels, queue.HashToken(rt), b.Capabilities)
	if errors.Is(err, queue.ErrMachineHeld) {
		s.unspendEnrol(spent)
		fail(w, http.StatusConflict, "the machine this runner names has a runner now; a machine moves to a new runner only by agentbus join, which the person approves")
		return
	}
	if err != nil {
		s.unspendEnrol(spent)
		s.internal(w)
		return
	}
	knownToken(rt)
	s.enrolled(rn, true)
	writeJSON(w, http.StatusCreated, Enrolled{Runner: rn, Token: rt, Heartbeat: s.cfg.Heartbeat.Milliseconds(),
		Lease: s.cfg.Lease.Milliseconds(), ProbeMS: s.cfg.ProbeEvery.Milliseconds(), ControlVersion: s.cfg.Version, Protocol: ProtocolVersion})
}

// enrolRefused is the reply to an enroll without the enrollment token, or
// with one already spent.
const enrolRefused = "the enrollment token is required, and adds one runner only"

// enrolOpen says tok is the enrollment token and no runner has enrolled with
// it yet.
func (s *Server) enrolOpen(tok string) bool {
	s.enrolMu.Lock()
	defer s.enrolMu.Unlock()
	return !s.spent && same(tok, s.enrol)
}

// spendEnrol spends the enrollment token if tok is it and it is not spent:
// it says whether this call spent it.
func (s *Server) spendEnrol(tok string) bool {
	s.enrolMu.Lock()
	defer s.enrolMu.Unlock()
	if s.spent || !same(tok, s.enrol) {
		return false
	}
	s.spent = true
	return true
}

// NewEnrollToken replaces the enrollment token with tok, not spent: the one
// before it adds no runner from now on. agentbus up makes one for each start
// of its built-in runner.
func (s *Server) NewEnrollToken(tok string) {
	s.enrolMu.Lock()
	s.enrol, s.spent = sha256.Sum256([]byte(tok)), false
	s.enrolMu.Unlock()
}

// unspendEnrol gives the token whose hash is sum back after an enroll that
// added no runner, unless it was replaced meanwhile (NewEnrollToken).
func (s *Server) unspendEnrol(sum [32]byte) {
	s.enrolMu.Lock()
	if s.enrol == sum {
		s.spent = false
	}
	s.enrolMu.Unlock()
}

// checkEnroll says what is wrong with an enroll or a sign-in's body, or "".
func (s *Server) checkEnroll(b EnrollRequest) string {
	if !speaks(b.Protocol) {
		return protocolWhy
	}
	if b.Name == "" || len(b.Name) > 128 || b.Capacity < 0 || b.Capacity > MaxCapacity || len(b.Labels) > 64 {
		return "name must be 1 to 128 bytes, capacity (ignored) 0 to 64, and at most 64 labels"
	}
	if msg := checkLabels(b.Labels); msg != "" {
		return msg
	}
	if b.Capabilities != nil {
		return b.Capabilities.Check()
	}
	return ""
}

// newRunnerToken is a new runner token: 256 random bits, four ids of 64
// bits each.
func newRunnerToken() string {
	return runnerTokenPrefix + queue.NewID("") + queue.NewID("") + queue.NewID("") + queue.NewID("")
}

// enrolled logs a runner added to control, and records it when record says
// so: only the enroll of the built-in runner, which made no request. The
// record names it by its machine id, so a runner whose enroll or sign-in
// named no machine is recorded when its first report names one. An approved
// sign-in, and a first report that names the machine, are recorded from the
// queue, after the request (jobs/due.go), never here.
func (s *Server) enrolled(rn queue.Runner, record bool) {
	if s.Logf != nil {
		s.Logf("runner.enrolled id=%s machine=%s name=%q", rn.ID, rn.MachineID(), rn.Name)
		// Open copies of the machine's sessions that are on no machine a
		// sign-in holds (queue's strandedTx), such as a copy made under a
		// 0.7.0 sign-in that named its machine under a key nothing reads:
		// Take gives a session's turns only to a runner of its copy's
		// machine, so no runner takes them. Said at once, never left to be
		// found.
		if rn.Stranded > 0 {
			s.Logf("runner.copies_held_elsewhere machine=%s copies=%d: these sessions' copies are on no machine a sign-in holds, such as one made by a sign-in that named no machine, so no runner takes their next turns; go on in a new session", rn.MachineID(), rn.Stranded)
		}
	}
	if record && s.cfg.Record != nil && rn.MachineID() != "" {
		if _, err := s.cfg.Record.AppendOnce(event.Event{ID: queue.NewID("evt_"), Kind: event.RunnerEnrolled, Time: rn.Created, Runner: rn.MachineID()}); err != nil && s.Logf != nil {
			s.Logf("store.error what=%s", event.RunnerEnrolled)
		}
	}
}

// reported records that a runner's report changed what a client reads of
// its CLIs (queue.BeatAnswer.Changed): runner.reported, which a client
// follows on the events stream to read the report again now.
func (s *Server) reported(rn queue.Runner) {
	if s.cfg.Record == nil || rn.MachineID() == "" {
		return
	}
	if _, err := s.cfg.Record.AppendOnce(event.Event{ID: queue.NewID("evt_"), Kind: event.RunnerReported, Time: time.Now().UTC(), Runner: rn.MachineID()}); err != nil && s.Logf != nil {
		s.Logf("store.error what=%s", event.RunnerReported)
	}
}

// TakeRequest is the body of POST /api/v0/runner/take.
type TakeRequest struct {
	// WaitMS is how long to wait for a job, up to 30000. Zero answers at
	// once.
	WaitMS int64 `json:"wait_ms"`
	// Protocol is the runner protocol the runner speaks: ProtocolVersion.
	Protocol int `json:"protocol"`
	// Lane is which of the runner's places the take is for (queue.Lane):
	// folders, a folder job of the runner's own machine (an apply, a typed
	// folder's check), in one of the folder places its report names
	// (inventory.folder_jobs);
	// delegated, a turn an agent started, in one of its delegated places
	// (its machine's turns at once); interactive, the person's
	// own turns and the workspace jobs, which are not counted.
	Lane queue.Lane `json:"lane"`
}

// protocolWhy refuses a runner of another protocol version.
var protocolWhy = "this runner speaks another runner protocol than control (" + strconv.Itoa(ProtocolVersion) +
	"): run the same agentbus release on both"

// TakenWork is the answer to a take that found work: a job, or a closed
// session whose workspace the runner must remove and then report removed.
type TakenWork struct {
	Job        *queue.Job       `json:"job,omitempty"`
	Attempt    *queue.Attempt   `json:"attempt,omitempty"`
	LeaseUntil *time.Time       `json:"lease_until,omitempty"`
	Cleanup    *queue.Workspace `json:"cleanup,omitempty"`
}

func (s *Server) take(w http.ResponseWriter, r *http.Request, rn queue.Runner) {
	var b TakeRequest
	protocol, ok := decodeRunner(r, &b)
	if ok && !speaks(protocol) {
		s.refuseProtocol(w, rn, protocol)
		return
	}
	if !ok || b.WaitMS < 0 {
		fail(w, http.StatusBadRequest, "the body must be one JSON object with wait_ms, 0 or more")
		return
	}
	if !b.Lane.Known() {
		fail(w, http.StatusBadRequest, "lane must be folders, delegated or interactive")
		return
	}
	wait := min(time.Duration(b.WaitMS)*time.Millisecond, s.cfg.MaxWait)
	notify, cancel := s.cfg.Queue.Notify()
	defer cancel()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(time.Second) // a lease that ran out frees a job with no signal
	defer tick.Stop()
	for {
		// A runner that hung up gets no claim. One that hangs up after the
		// claim loses it to the lease, which costs nothing: it is taken.
		if r.Context().Err() != nil {
			return
		}
		j, a, ok, cleanup, err := s.cfg.Queue.Take(rn.ID, s.cfg.Lease, b.Lane)
		if err != nil {
			s.internal(w)
			return
		}
		if cleanup != nil {
			writeJSON(w, http.StatusOK, TakenWork{Cleanup: cleanup})
			return
		}
		if ok {
			// Before its runner can start it: its turn.asked (due.go), and the
			// end of a lost turn before it in its session (closedLost).
			if j.Kind == queue.KindTurn && !(s.recordDue() && s.closedLost()) {
				// Not handed over: the claim goes back at once, so the job
				// runs on the next take, not a lease later (queue.GiveBack).
				_ = s.cfg.Queue.GiveBack(rn.ID, a.ID, a.Number)
				s.internal(w)
				return
			}
			s.directFolder(&j)
			writeJSON(w, http.StatusOK, TakenWork{Job: &j, Attempt: &a, LeaseUntil: &a.LeaseUntil})
			return
		}
		select {
		case <-notify:
		case <-tick.C:
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-r.Context().Done():
			return
		}
	}
}

// AttemptCall is the body of start and heartbeat: the attempt's number.
type AttemptCall struct {
	Number int `json:"number"`
	// Protocol: the runner protocol the runner speaks, from 13. A runner
	// that sends none (before 13) is given no message's note: it would
	// neither claim it nor name its sender.
	Protocol int `json:"protocol,omitempty"`
	// Checkpoints, on a heartbeat: the runner's answers to the checkpoints
	// asked of the attempt's turn (AttemptBeat.Checkpoints).
	Checkpoints []queue.CheckpointTaken `json:"checkpoints,omitempty"`
}

// AttemptStarted is the answer to start.
type AttemptStarted struct {
	Attempt queue.Attempt `json:"attempt"`
	// Cancel: the job was asked to stop. Finish it as cancelled.
	Cancel bool `json:"cancel"`
	// Token is the attempt's turn token, minted by control (tokens.go): the
	// agent's token for control's API, and nothing else. It works while the
	// attempt is current and the turn's child runs.
	Token string `json:"token"`
	// StandIn is the credential the agent's model calls carry in place of
	// its sign-in or key (tokens.go): control's relay swaps it for the real
	// one, and it is good nowhere else. It works while the attempt is
	// current and the turn's child runs. A runner that holds no secret gives
	// its agent this, never Token, as its sign-in.
	StandIn string `json:"stand_in"`
	// Signin, when set, is why the turn's agent cannot reach its model now,
	// in a sentence that says what to do: a key control does not hold
	// (signin), or, for a turn on its tool's own login, the runner's row
	// saying the tool is not logged in there (loginWhy), such as "Codex
	// isn't logged in on build-box. Run `codex login` there, or give this
	// agent a key." The runner refuses the turn with it before the agent
	// starts, so the person reads it rather than a vendor's error.
	Signin string `json:"signin,omitempty"`
	// Settings, on a turn's attempt, are the settings the turn runs under,
	// taken once when it starts (turnRules): its commands and tools at the
	// gateway and its calls to control's API are all decided by these rules.
	// RulesRefused, set instead, is why control has no rules to give it: the
	// turn is refused with it.
	Settings     *settings.RunnerSettings `json:"settings,omitempty"`
	RulesRefused *RulesRefusal            `json:"rules_refused,omitempty"`
	// AgentNames, on a turn's attempt, are the saved agents' names by their
	// id: a turn on another harness than its session's latest names the
	// earlier turns' agents by them (run.Config.AgentName). The saved agents
	// live on control; a runner keeps none.
	AgentNames map[string]string `json:"agent_names,omitempty"`
	// Agent, on a turn's attempt, is the turn's own saved agent as control
	// holds it now: the turn is told its name and description
	// (run.Request.AgentName). Read at every start, so an edit shows from
	// the next turn. Absent when the turn names no saved agent, or it is gone.
	Agent *TurnAgent `json:"agent,omitempty"`
	// Notes, on a turn's attempt, are the notes of its session no turn has
	// been given yet (queue/notes.go): an earlier turn's that it never
	// passed on, or this turn's own while it waited. The runner gives them as
	// AttemptBeat's.
	Notes []queue.Note `json:"notes,omitempty"`
}

// TurnAgent is a turn's saved agent, as its turn is told it.
type TurnAgent struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Install is how a person installs the turn's harness, in the words of the
	// package the agent was made from (packages.Needs.Runner): the turn's
	// refusal on a machine without the program says it (run.Request.Install).
	// Empty: the package says none, and the runner has the harness's own hint.
	Install string `json:"install,omitempty"`
}

// RulesRefusal is a setting control cannot use, so a turn cannot start: where
// it is, what is wrong with it and how to fix it, as settings.Error says them.
type RulesRefusal struct {
	Setting string `json:"setting"`
	Where   string `json:"where"`
	Why     string `json:"why"`
	Fix     string `json:"fix"`
}

// Err is r as the settings error a turn is refused with.
func (r *RulesRefusal) Err() *settings.Error {
	return &settings.Error{Setting: r.Setting, Where: r.Where, Why: r.Why, Fix: r.Fix}
}

func (s *Server) start(w http.ResponseWriter, r *http.Request, rn queue.Runner) {
	var b AttemptCall
	if !decode(r, &b) {
		fail(w, http.StatusBadRequest, "the body must be one JSON object with number")
		return
	}
	a, c, err := s.cfg.Queue.Start(rn.ID, r.PathValue("id"), b.Number, s.cfg.Lease)
	if err != nil {
		s.queueError(w, err)
		return
	}
	st := AttemptStarted{Attempt: a, Cancel: c, Token: s.mint(rn.ID, a.ID, a.Number)}
	j, err := s.cfg.Queue.Current(rn.ID, a.ID, a.Number)
	if (err != nil || j.Kind == queue.KindTurn) && !s.recordDue() { // its turn.taken, before its turn.started (due.go)
		s.internal(w)
		return
	}
	// A turn on its tool's own login gets no stand-in: its calls go to the
	// vendor on the tool's own login, never through control's relay, and
	// control holds no credential for them (own.go). Which login, and why
	// the turn cannot start if it cannot, are one decision (loginChoice),
	// made at the attempt's first start and pinned on it
	// (queue.LoginChoice): a start sent again gets all of the first one's,
	// never a part decided again; the record reads it from the attempt, and
	// the runner applies it.
	var pinned queue.LoginChoice
	if err == nil {
		if pinned, err = s.cfg.Queue.PinLogin(rn.ID, a.ID, a.Number, s.loginChoice(rn, j)); err != nil {
			s.queueError(w, err)
			return
		}
		st.Attempt.OwnLogin, st.Attempt.HomeLogin = pinned.Own, pinned.Home
	}
	if !st.Attempt.OwnLogin {
		if st.StandIn = s.standIn(rn.ID, a.ID, a.Number); st.StandIn == "" {
			fail(w, http.StatusInternalServerError, "control could not make the turn's stand-in credential")
			return
		}
	}
	if err == nil {
		st.Signin = pinned.Refused
		if j.Kind == queue.KindTurn {
			rules, err := s.turnRules(rn.ID, j, a)
			var se *settings.Error
			switch {
			case errors.As(err, &se):
				st.RulesRefused = &RulesRefusal{Setting: se.Setting, Where: se.Where, Why: se.Why, Fix: se.Fix}
			case err != nil:
				s.internal(w)
				return
			default:
				st.Settings = rules
			}
			if st.Notes, err = s.cfg.Queue.AttemptNotes(rn.ID, a.ID, a.Number, b.Protocol >= 13); err != nil {
				s.queueError(w, err)
				return
			}
			if s.cfg.Agents != nil {
				st.AgentNames = map[string]string{}
				for _, ag := range s.cfg.Agents.List() {
					st.AgentNames[string(ag.ID)] = ag.Name
				}
				if j.Spec.AgentID != "" {
					if ag, err := s.cfg.Agents.Get(j.Spec.AgentID); err == nil {
						st.Agent = &TurnAgent{Name: ag.Name, Description: ag.Description}
						if ag.From != nil {
							p, _ := s.cfg.Packages.Get(packages.KindAgent, ag.From.Package)
							st.Agent.Install = p.HowOnRunner(j.Spec.Harness)
						}
					}
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, st)
}

// signin says why the agent of j's turn, a turn not on its tool's own login,
// can get no credential from control now (keyReady), or "". A
// plan turn here is one whose tool's own login AgentBus cannot use
// (NotOwnLogin): control holds no personal login to give it. A job whose
// agent control cannot tell yet gets "": the relay says why on its first
// call.
func (s *Server) signin(j queue.Job) string {
	if j.Kind != queue.KindTurn {
		return ""
	}
	sp, why := s.agentOf(j)
	if why != "" || sp.Harness == "" {
		return ""
	}
	access := sp.Access
	switch access {
	case harness.None:
		return "" // no model, so no credential
	case "", harness.Subscription:
		if h, ok := harness.Get(sp.Harness); ok {
			return NotOwnLogin(h.Info())
		}
		return ""
	}
	if s.cfg.Secrets == nil {
		return "" // no store: the relay says why on the first call
	}
	_, _, why = s.keyOf(sp, s.upstreamOf(access, sp.Harness))
	return why
}

// AttemptBeat is the answer to a heartbeat.
type AttemptBeat struct {
	LeaseUntil time.Time `json:"lease_until"`
	Cancel     bool      `json:"cancel"`
	// Notes are the notes of the turn's session it has not been given yet
	// (queue/notes.go). The runner gives each one once, at the turn's next
	// main-thread model call.
	Notes []queue.Note `json:"notes,omitempty"`
	// Update is the asks the turn's agent made to take in the person's folder
	// (queue/turnupdate.go), nil when it made none. The runner merges at the
	// turn's next main-thread model call.
	Update *queue.UpdateAsk `json:"update,omitempty"`
	// Checkpoints are the checkpoints asked of the turn's copy not answered
	// yet (queue/checkpoints.go). The runner records each now, and answers
	// on its next heartbeat, which it sends at once.
	Checkpoints []queue.CheckpointAsk `json:"checkpoints,omitempty"`
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request, rn queue.Runner) {
	var b AttemptCall
	if !decode(r, &b) {
		fail(w, http.StatusBadRequest, "the body must be one JSON object with number")
		return
	}
	until, c, err := s.cfg.Queue.Heartbeat(rn.ID, r.PathValue("id"), b.Number, s.cfg.Lease)
	if err != nil {
		s.queueError(w, err)
		return
	}
	if err := s.cfg.Queue.CheckpointsTaken(rn.ID, r.PathValue("id"), b.Number, b.Checkpoints); err != nil {
		s.queueError(w, err)
		return
	}
	notes, err := s.cfg.Queue.AttemptNotes(rn.ID, r.PathValue("id"), b.Number, b.Protocol >= 13)
	if err != nil {
		s.queueError(w, err)
		return
	}
	asks, err := s.cfg.Queue.AttemptCheckpoints(rn.ID, r.PathValue("id"), b.Number)
	if err != nil {
		s.queueError(w, err)
		return
	}
	update, err := s.cfg.Queue.AttemptUpdate(rn.ID, r.PathValue("id"), b.Number)
	if err != nil {
		s.queueError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, AttemptBeat{LeaseUntil: until, Cancel: c, Notes: notes, Checkpoints: asks, Update: update})
}

// NoteClaim is the body of a notes claim, and its answer: the notes that
// carry a message, which the attempt's turn is about to give, and those it
// may (queue.ClaimNotes).
type NoteClaim struct {
	Number int     `json:"number,omitempty"`
	Notes  []int64 `json:"notes"`
}

// claimNotes claims notes for the attempt's turn before a call carries them.
func (s *Server) claimNotes(w http.ResponseWriter, r *http.Request, rn queue.Runner) {
	var b NoteClaim
	if !decode(r, &b) || len(b.Notes) > queue.MaxNotes {
		fail(w, http.StatusBadRequest, "the body must be one JSON object with number and at most 20 notes")
		return
	}
	got, err := s.cfg.Queue.ClaimNotes(rn.ID, r.PathValue("id"), b.Number, b.Notes)
	if err != nil {
		s.queueError(w, err)
		return
	}
	if got == nil {
		got = []int64{}
	}
	writeJSON(w, http.StatusOK, NoteClaim{Notes: got})
}

// Events is the body of an events batch: the attempt's number, the sequence
// number of the first event, and the events.
type EventBatch struct {
	Number int                  `json:"number"`
	Offset int64                `json:"offset"`
	Events []queue.AttemptEvent `json:"events"`
}

// EventBatchAck is the answer to an events batch.
type EventBatchAck struct {
	Next    int64 `json:"next"`
	Current bool  `json:"current"`
}

func (s *Server) events(w http.ResponseWriter, r *http.Request, rn queue.Runner) {
	var b EventBatch
	if !decode(r, &b) || len(b.Events) > MaxBatch {
		fail(w, http.StatusBadRequest, "the body must be one JSON object with number, offset and at most 500 events")
		return
	}
	for _, e := range b.Events {
		if e.Kind == "" || len(e.Kind) > 64 {
			fail(w, http.StatusBadRequest, "every event needs a kind of 1 to 64 bytes")
			return
		}
	}
	next, cur, err := s.cfg.Queue.AddEvents(rn.ID, r.PathValue("id"), b.Number, b.Offset, b.Events)
	if err != nil {
		s.queueError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, EventBatchAck{next, cur})
}

// FinishCall is the body of finish: the attempt's number and how it ended.
type FinishCall struct {
	Number    int              `json:"number"`
	Status    string           `json:"status"`
	Reason    string           `json:"reason,omitempty"`
	Result    json.RawMessage  `json:"result,omitempty"`
	LastSeq   int64            `json:"last_seq"`
	Session   string           `json:"session,omitempty"`
	Workspace *queue.Workspace `json:"workspace,omitempty"`
	// Notes, for a turn: the ids of control's notes it was given
	// (queue.Finish.Notes).
	Notes []int64 `json:"notes,omitempty"`
}

// Finishing is the body of finish for the attempt numbered number. B15: no
// verdict on the wire — a review is a normal turn.
func Finishing(number int, f queue.Finish) FinishCall {
	return FinishCall{Number: number, Status: f.Status, Reason: f.Reason, Result: f.Result,
		LastSeq: f.LastSeq, Session: f.Session, Workspace: f.Workspace, Notes: f.Notes}
}

func (b FinishCall) finish() queue.Finish {
	return queue.Finish{Status: b.Status, Reason: b.Reason, Result: b.Result, LastSeq: b.LastSeq,
		Session: b.Session, Workspace: b.Workspace, Notes: b.Notes}
}

func (s *Server) finish(w http.ResponseWriter, r *http.Request, rn queue.Runner) {
	var b FinishCall
	if !decode(r, &b) {
		fail(w, http.StatusBadRequest, "the body must be one JSON object with number, status and optionally reason, verdict, result and last_seq")
		return
	}
	f := b.finish()
	if s.fin == nil {
		// No record: nothing to write first, so the finish ends the job.
		j, err := s.cfg.Queue.End(rn.ID, r.PathValue("id"), b.Number, f)
		if err != nil {
			s.queueError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, j)
		return
	}
	// The route only saves the finish (Accept) and waits: control's one
	// finisher writes its outcome to the record and then ends the job
	// (finisher.go). The same finish sent again changes nothing.
	defer s.fin.expect(r.PathValue("id"))()
	cur, ended, err := s.cfg.Queue.Accept(rn.ID, r.PathValue("id"), b.Number, f)
	if err != nil {
		s.queueError(w, err)
		return
	}
	if ended {
		writeJSON(w, http.StatusOK, cur)
		return
	}
	j, err := s.fin.await(r.Context(), cur.Team, cur.ID, r.PathValue("id"))
	switch {
	case errors.Is(err, errOutcome):
		s.internal(w) // saved: the finisher tries again; so may the runner
		return
	case errors.Is(err, errFinishing):
		// The caller left: nobody reads this answer.
		fail(w, http.StatusServiceUnavailable, "the finish is saved and is being ended; send it again")
		return
	case err != nil:
		s.queueError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, j)
}

// checkLabels says what is wrong with a runner's labels, or "".
func checkLabels(labels []string) string {
	if len(labels) > 64 {
		return "at most 64 labels"
	}
	for _, l := range labels {
		if !queue.LabelOK(l) {
			return "each label is 1 to 64 of A-Z, a-z, 0-9 and . _ : -, starting with a letter or digit"
		}
	}
	return ""
}
