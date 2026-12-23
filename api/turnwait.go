package api

// Waiting for a turn to end: GET /api/v0/turns/{id}?wait=25 (0.7.5). The read
// answers as soon as the turn is settled (turnSettled), or once that many
// seconds passed, with the turn as it stands then.
//
// A wait hears of the end from the event log. One listener (hearTurns), which
// runs only while someone waits, follows the log for every wait: it reads the
// turn ids of the events that can settle a turn, once per signal, and wakes the
// waits on those turns. So a write to the record costs one indexed read
// however many wait, and a wait reads its own turn only when it moved.
//
// No end is missed: a wait is entered before its first read of the turn. An
// end recorded before that read is in it, and one recorded after it is past
// the listener's position, or the listener finds the wait when it gets there.
// The job ends before its turn.ended is recorded (jobs/finisher.go), so a wait
// that turn.ended wakes reads how the job ended. A stopped turn answers sooner,
// once its agent has ended: it reads canceled then, as a plain read does (view),
// and can still turn failed when its job ends.
//
// The time is the API's clock (Config.Now), read at each signal of
// store.Wait, which comes at least once a second (store.WaitPoll). So a wait
// that runs out answers up to a second late, and no timer is a wait's own.

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/queue"
	"github.com/staysup/agentbus/store"
)

const (
	// MaxTurnWait is the longest wait a read of a turn takes, in seconds. It
	// is under the minute after which tool callers and proxies commonly give
	// up on a call, with room for the second a wait can run over. The service
	// itself sets no limit on writing an answer (http.Server.WriteTimeout is
	// not set in cmd/agentbus).
	MaxTurnWait = 25
	// MaxTurnWaits bounds the waits open at once, service-wide. Each holds a
	// connection and a goroutine; past the bound a read that would wait is 429.
	MaxTurnWaits = 512
	// MaxTurnWaitsEach bounds the waits one key has open, so no key takes them
	// all: an API key, or a turn's own token, which counts by its turn. It is
	// far more turns than a cockpit or an assistant follows at once.
	MaxTurnWaitsEach = 64
)

const (
	waitRefused  = "wait must be a whole number of seconds from 0 to 25; to wait longer, ask again when it answers"
	tooManyWaits = "too many reads are waiting for a turn to end on this service (512 at most); read the turn without wait, or retry in a moment"
	tooManyOwn   = "too many reads with this key are waiting for a turn to end (64 at most for one key); let one answer first, or read the turn without wait"
)

// settlingKinds are the events that can settle a turn: its end, by its job
// (turn.ended, command.ended) or by its agent (run.ended, or turn.completed for
// a turn this service did not run), and a call of it held for the person.
// turn.started is here since a held call shows only on a turn that started.
var settlingKinds = []event.Kind{event.TurnEnded, event.CommandEnded, event.RunEnded, event.TurnCompleted,
	event.ApprovalRequested, event.TurnStarted}

// turnSettled says a wait has nothing more to wait for: the turn ended, or it
// is held for the person's approval, which the caller must tell them.
//
// A turn sent and not yet recorded is submitted, from its job, so it is waited
// for like any turn. A message offered to a working turn as a note is no turn
// (queue.Job.Hidden): findTurn answers it 404 at once, with or without wait,
// since it may never run, and then nothing would ever end the wait.
func turnSettled(state string) bool {
	switch state {
	case queue.TurnSubmitted, queue.TurnWorking:
		return false
	}
	return true
}

// turnWaits are the waits open now, by turn id. Its zero value is ready.
type turnWaits struct {
	mu   sync.Mutex
	open map[string]map[*turnWait]struct{}
	n    int            // the reads that wait: open less those that follow a turn
	by   map[waiter]int // how many each key has open
	// quiet ends the listener. Nil while no one waits or follows.
	quiet context.CancelFunc
	// stopping: the service stops, so no read waits any more.
	stopping bool
}

// waiter is who waits, as MaxTurnWaitsEach counts them: an API key by its id,
// or a turn's token by its turn.
type waiter struct{ key, turn string }

// turnWait is one wait. wake is signalled when it should read its turn again.
type turnWait struct {
	wake  chan struct{}
	until time.Time // zero: until it leaves (followTurn)
}

func (t *turnWait) signal() {
	select {
	case t.wake <- struct{}{}:
	default: // already signalled
	}
}

// enterWait enters a wait of who on turn id until the time until, and starts
// the listener if it is the first. When too many wait it enters none, and full
// says which limit it was.
func (a *API) enterWait(who waiter, id string, until time.Time) (t *turnWait, leave func(), full string) {
	ws := &a.turnWaits
	ws.mu.Lock()
	defer ws.mu.Unlock()
	switch {
	case ws.by[who] >= MaxTurnWaitsEach:
		return nil, nil, tooManyOwn
	case ws.n >= MaxTurnWaits:
		return nil, nil, tooManyWaits
	}
	t = &turnWait{wake: make(chan struct{}, 1), until: until}
	a.listen(id, t)
	if ws.by == nil {
		ws.by = map[waiter]int{}
	}
	ws.by[who]++
	ws.n++
	return t, func() {
		ws.mu.Lock()
		defer ws.mu.Unlock()
		ws.unlisten(id, t)
		if ws.by[who]--; ws.by[who] == 0 {
			delete(ws.by, who)
		}
		ws.n--
	}, ""
}

// followTurn enters a request that works for turn id and ends with it, such
// as its git's: wake is signalled when the turn may have ended. It waits for
// no answer, so it takes none of the places reads wait in.
func (a *API) followTurn(id string) (t *turnWait, leave func()) {
	ws := &a.turnWaits
	ws.mu.Lock()
	defer ws.mu.Unlock()
	t = &turnWait{wake: make(chan struct{}, 1)}
	a.listen(id, t)
	return t, func() {
		ws.mu.Lock()
		defer ws.mu.Unlock()
		ws.unlisten(id, t)
	}
}

// listen enters t on turn id, and starts the listener if it is the first.
// The caller holds turnWaits.mu.
func (a *API) listen(id string, t *turnWait) {
	ws := &a.turnWaits
	if ws.open == nil {
		ws.open = map[string]map[*turnWait]struct{}{}
	}
	if len(ws.open) == 0 {
		ctx, cancel := context.WithCancel(context.Background())
		ws.quiet = cancel
		// Listening before the position is read: every later write signals.
		signals := a.cfg.Store.Wait(ctx)
		go a.hearTurns(signals, a.cfg.Store.Last())
	}
	if ws.open[id] == nil {
		ws.open[id] = map[*turnWait]struct{}{}
	}
	ws.open[id][t] = struct{}{}
}

// unlisten takes t off turn id, and ends the listener if it was the last.
// The caller holds mu.
func (ws *turnWaits) unlisten(id string, t *turnWait) {
	delete(ws.open[id], t)
	if len(ws.open[id]) == 0 {
		delete(ws.open, id)
	}
	if len(ws.open) == 0 {
		ws.quiet()
		ws.quiet = nil
	}
}

// hearTurns follows the event log from after, until signals closes: it wakes
// the waits whose turn moved, and those whose time is over.
func (a *API) hearTurns(signals <-chan struct{}, after int64) {
	for range signals {
		var moved []string
		if last := a.cfg.Store.Last(); last > after {
			// A failed read is tried again at the next signal.
			if turns, err := a.cfg.Store.TurnsOfKinds(after, last, settlingKinds); err == nil {
				moved, after = turns, last
			}
		}
		a.turnWaits.tell(moved, a.cfg.Now())
	}
}

// tell wakes the waits on the turns moved, and those whose time is over at now.
func (ws *turnWaits) tell(moved []string, now time.Time) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	for _, id := range moved {
		for t := range ws.open[id] {
			t.signal()
		}
	}
	for _, waits := range ws.open {
		for t := range waits {
			if !t.until.IsZero() && !now.Before(t.until) {
				t.signal()
			}
		}
	}
}

func (ws *turnWaits) ended() bool {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	return ws.stopping
}

// EndTurnWaits ends every wait for a turn at once, each answered with its turn
// as it stands, and lets none wait from now on. The service calls it as it
// begins to stop.
func (a *API) EndTurnWaits() {
	ws := &a.turnWaits
	ws.mu.Lock()
	defer ws.mu.Unlock()
	ws.stopping = true
	for _, waits := range ws.open {
		for t := range waits {
			t.signal()
		}
	}
}

// waitForTurn holds a read of turn id for as long as its wait query says, or
// until the turn is settled. The door checked the caller before it; it checks
// them again before the answer. False: it has answered.
func (a *API) waitForTurn(w http.ResponseWriter, r *http.Request, id string) bool {
	vs, sent := r.URL.Query()["wait"]
	if !sent {
		return true
	}
	secs, err := strconv.Atoi(vs[0])
	if err != nil || len(vs) != 1 || secs < 0 || secs > MaxTurnWait {
		writeError(w, http.StatusBadRequest, waitRefused)
		return false
	}
	if secs == 0 {
		return true
	}
	// A body left unread would keep the server from seeing the caller go.
	if !noBody(w, r) {
		return false
	}
	until := a.cfg.Now().Add(time.Duration(secs) * time.Second)
	c := callerOf(r)
	t, leave, full := a.enterWait(waiter{c.KeyID, c.Turn}, id, until)
	if full == "" {
		defer leave()
	}
	for {
		state, ok := a.stateOfTurn(w, r, id)
		if !ok {
			return false
		}
		if turnSettled(state) || a.turnWaits.ended() || !a.cfg.Now().Before(until) {
			return a.mayStillRead(w, r, id)
		}
		if full != "" {
			writeError(w, http.StatusTooManyRequests, full)
			return false
		}
		select {
		case <-t.wake:
		case <-r.Context().Done():
			// The caller went, or their key was revoked (keyRequests), which
			// is answered 401. A caller who went is still answered, with the
			// turn as it stands: an app goes on with its steps when its
			// caller goes, and a step with no status reads as an empty 200.
			return a.mayStillRead(w, r, id)
		}
	}
}

// stateOfTurn is turn id's state now, as the turn's view shows it. ok false has
// answered.
func (a *API) stateOfTurn(w http.ResponseWriter, r *http.Request, id string) (state string, ok bool) {
	rec, j, ok := a.findTurn(w, r, id)
	if !ok {
		return "", false
	}
	if rec == nil {
		return queue.TurnState(j.State), true // not started, so no call of it is held
	}
	held, err := a.cfg.Store.HeldTurns([]store.TurnRef{foundRef(rec, j)})
	if err != nil {
		a.internal(w)
		return "", false
	}
	return a.view(*rec, j, held).State, true
}

// mayStillRead checks the caller of a read of turn id again, as the door did
// when it came in: the token still holds, and its grant still reaches the turn.
// False has answered.
func (a *API) mayStillRead(w http.ResponseWriter, r *http.Request, id string) bool {
	g, ok := a.authorized(r)
	if !ok {
		msg := "a valid bearer token is required"
		if a.turnTokenEnded(r) {
			msg = turnTokenEnded
		}
		writeError(w, http.StatusUnauthorized, msg)
		return false
	}
	_, ok = a.allow(w, r, a.byOp["getTurn"], id, g)
	return ok
}
