package api

// The git form's routes: GET and POST /api/v0/integrations/{id}/git/{path}.
// A turn's git reaches the service through a plain pass-through at the edge
// (integration.Edge.Git): the rules decide the request by name before
// anything leaves and before its body is read, the call is recorded, control
// adds the secret, and the bytes go on as they come, each way. The service
// decides what is allowed there (his decision, 2026-12-23).

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/staysup/agentbus/gateway"
	"github.com/staysup/agentbus/integration"
	"github.com/staysup/agentbus/queue"
)

const integrationGitDoc = "The integration's git repositories, for git itself: a git remote is $AGENTBUS_URL<remote><owner>/<repo>.git, where GET /api/v0/integrations/{id} names remote, a path. Send the turn's own token as a bearer token (git: http.extraHeader). It takes git's smart HTTP on <owner>/<repo>.git and nothing else: GET info/refs with service=git-upload-pack or service=git-receive-pack, POST git-upload-pack and POST git-receive-pack. " +
	"Control passes each request on to the service with the integration's secret added, and the answer back, each as it comes: it never reads git's protocol, holds no repository, and bounds neither size nor time. At most 16 requests of one turn or key are under way at once, and 128 on the service: one more is 429, and nothing leaves. " +
	"What a push may do is the service's to say, by its own rules (GitHub: rulesets) and the token's rights; AgentBus checks no branch, tag, delete or forced push. Set them before you add the integration. " +
	"The rules decide each request before anything leaves and before its body is read: a clone, a fetch and a refs list as <integration>_git_read, a push as <integration>_git_push. Allow passes it, ask holds it for a person and shows the repository, forbid refuses it. The refs list git reads before a push changes nothing, so it is a read, and an ask on pushes asks at the push itself; where the rules forbid the push, its refs list is refused too, since git shows the words of a refused refs list and only the status of a refused push. git sends a push over its http.postBuffer (1 MiB) as two requests, an empty one first, so an ask holds each. " +
	"Of the request only Content-Type, Accept, Content-Encoding and Git-Protocol go on, each in the shape git sends it. Of the answer only a 2xx with git's own Content-Type comes back, with that type and Cache-Control: no-cache; anything else is fixed words in plain text, never the service's body or headers. A redirect is never followed. " +
	"Recorded as integration.requested and integration.completed, with the repository, the service's status and the bytes each way. A 200 on a push does not say the service took it: a refused branch is a 200 too. git's own answer says that, and AgentBus does not read it. " +
	"The request ends when git closes it, or when the turn or its token ends. Removing the integration or setting its secret again stops new requests at once; one the service has already begun to take goes on to its end."

var (
	integrationGitReplies = []reply{{status: 200, doc: "The service's answer, passed through as it comes.", raw: true}, badRequest,
		fail(http.StatusForbidden, "The rules refuse the call, a person refused it, the token may not call it, or the service refused the request (403); the body, plain text, says which."),
		fail(http.StatusNotFound, "No such integration, it has no git form, the path is not git's smart HTTP on <owner>/<repo>.git, or the service has no such repository the token can see; the body says which."),
		fail(http.StatusUnsupportedMediaType, "The request's Content-Type or Content-Encoding is not one git sends."),
		fail(http.StatusTooManyRequests, "Too many git requests are under way: 16 of this turn or key, or 128 on this service; the body says which. Nothing left."),
		fail(http.StatusBadGateway, "The secret cannot be used, the service refused the token (401), could not be reached, sent the request elsewhere, or answered with something that is not git's; the body says which. Never 401 for the service's own, which would make git ask for a password.")}
)

// gitTurnEnded is a request whose turn or token ended before it left.
const gitTurnEnded = "the turn or its token ended before the request left, so nothing was sent"

// integrationGit passes one request of a turn's git on to an integration's
// service.
func (a *API) integrationGit(w http.ResponseWriter, r *http.Request, id string) {
	if a.cfg.Integrations == nil {
		gitError(w, http.StatusNotFound, noIntegrations)
		return
	}
	rec, ok := a.cfg.Integrations.Get(id)
	if !ok || rec.Git == nil {
		gitError(w, http.StatusNotFound, noIntegration)
		return
	}
	_, escaped, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), integrationPrefix+"/"), "/git/")
	rt, ok := integration.GitRouteOf(r.Method, escaped, r.URL.RawQuery)
	if !ok || (rt.Refs && r.ContentLength != 0) {
		gitError(w, http.StatusNotFound, "the integration "+rec.Name+" serves git's smart HTTP on <owner>/<repo>.git only")
		return
	}
	// call_api keeps an answer whole, in memory.
	if _, ok := w.(*toolRecorder); ok {
		gitError(w, http.StatusBadRequest, "this path is for git itself: use it as a git remote, not through call_api")
		return
	}
	// Its place is held until the request is over: while a person is asked,
	// and until its upload and its answer have ended.
	free, full := a.gitPlaces.enter(callerOf(r))
	if full != "" {
		gitError(w, http.StatusTooManyRequests, full)
		return
	}
	defer free()
	ctx, leave := a.whileTurnRuns(w, r)
	defer leave()
	r = r.WithContext(ctx)
	c := callerOf(r)
	part, kind := integration.GitRead, integration.KindRead
	if rt.Push && (!rt.Refs || a.integrationForbids(c, integration.ToolName(rec.Name, integration.GitPush))) {
		part, kind = integration.GitPush, integration.KindSend
	}
	name := integration.ToolName(rec.Name, part)
	if ok, res := a.gateIntegration(r, c, name, map[string]any{"repository": rt.Repo}); !ok {
		status := res.status
		if status == 0 {
			status = http.StatusForbidden
		}
		gitError(w, status, toolText(res))
		return
	}
	ic := a.newIntegrationCall(r, c, rec, name, kind)
	ic.repo = rt.Repo
	if err := ic.requested(); err != nil {
		if errors.Is(err, queue.ErrTreeRevoked) {
			gitError(w, http.StatusUnauthorized, "a valid bearer token is required")
			return
		}
		gitError(w, http.StatusInternalServerError, "the call could not be recorded, so it did not leave")
		return
	}
	// Admitted: the body may take as long as it moves, and the answer too.
	// Only a refused request's body has a deadline (ServeHTTP).
	setReadDeadline(w, noDeadline)
	// The answer may begin before the body is whole.
	_ = http.NewResponseController(w).EnableFullDuplex()
	if ctx.Err() != nil {
		ic.completed(0, 0, gitTurnEnded)
		panic(http.ErrAbortHandler)
	}
	up := integration.NewUpload(r.Body)
	defer func() {
		// The turn has its answer. A read of its body that still waits is
		// ended only now, and unwatched: ending it cancels the request, which
		// must not reach the answer (whileTurnRuns).
		leave()
		up.Stop(func() { setReadDeadline(w, passed) })
		// What is left of a body the service did not wait for is read by
		// the server, for this long at most.
		setReadDeadline(w, a.cfg.BodyTimeout)
	}()
	sent, err := a.edge().Git(ctx, rec, rt, r, up, w)
	ic.sent = sent.Up
	var ref *integration.Refused
	switch {
	case err == nil:
		ic.completed(sent.Status, sent.Down, "")
	case errors.As(err, &ref):
		ic.completed(sent.Status, sent.Down, ref.Why)
		if ref.Cut || ctx.Err() != nil {
			// Never a clean end: git would read what it got as whole.
			panic(http.ErrAbortHandler)
		}
		gitError(w, ref.Status, ref.Why)
	default:
		ic.completed(sent.Status, sent.Down, "the call through the integration failed")
		panic(http.ErrAbortHandler)
	}
}

// A git request has no time limit, so what bounds the requests a caller, or
// all of them, can leave open is their number: each holds two connections, a
// few goroutines and two small buffers.
const (
	// MaxGitCalls bounds the git requests under way at once, service-wide.
	MaxGitCalls = 128
	// MaxGitCallsEach bounds one caller's, a turn's or an API key's, so none
	// takes them all. git itself makes one at a time for each repository.
	MaxGitCallsEach = 16
)

const (
	tooManyGit    = "too many git requests are under way on this service (128 at most); retry in a moment"
	tooManyOwnGit = "too many git requests of this turn or key are under way (16 at most); let one end, and retry"
)

// gitPlaces are the git requests under way. Its zero value is ready.
type gitPlaces struct {
	mu sync.Mutex
	n  int
	by map[waiter]int
}

// enter takes a place for a request of c, never waiting: full says which
// limit left none. free gives it back.
func (g *gitPlaces) enter(c *caller) (free func(), full string) {
	who := waiter{key: c.KeyID}
	if c.Turn != "" {
		who = waiter{turn: c.Turn}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.by[who] >= MaxGitCallsEach:
		return nil, tooManyOwnGit
	case g.n >= MaxGitCalls:
		return nil, tooManyGit
	}
	if g.by == nil {
		g.by = map[waiter]int{}
	}
	g.n++
	g.by[who]++
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.n--
		if g.by[who]--; g.by[who] == 0 {
			delete(g.by, who)
		}
	}, ""
}

// whileTurnRuns is r's context, ended too when its turn's token stops
// working: the turn ended, or a key above it was revoked (keyRequests ends
// r's own context then). The record says a turn ended (turnwait.go); the
// connection may not, since a body the service has stopped taking is not
// read, and an unread connection does not show that git closed it. Once it
// ends, no read or write of the connection waits any more. leave must be
// called before the handler returns.
func (a *API) whileTurnRuns(w http.ResponseWriter, r *http.Request) (context.Context, func()) {
	ctx, cancel := context.WithCancel(r.Context())
	unblocked := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(unblocked)
		unblock(w)
	})
	away := func() {}
	if turn := callerOf(r).Turn; turn != "" {
		var moved *turnWait
		moved, away = a.followTurn(turn)
		go func() {
			for {
				// Read first: the turn may have ended before it was followed.
				if _, ok := a.authorized(r); !ok || a.turnWaits.ended() {
					cancel()
					return
				}
				select {
				case <-moved.wake:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	return ctx, sync.OnceFunc(func() {
		if !stop() {
			<-unblocked // it touches the connection no more once this returns
		}
		cancel()
		away()
	})
}

// gitError answers status with why in plain text, the one type git shows.
// git shows the words of a refused refs list, and of a refused fetch or push
// its status alone.
func gitError(w http.ResponseWriter, status int, why string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, why+"\n")
}

// integrationForbids says the caller's rules refuse name outright.
func (a *API) integrationForbids(c *caller, name string) bool {
	act, err := a.integrationActorOf(c)
	if err != nil {
		return true // the gate answers why
	}
	if act.person {
		return false
	}
	dec, _ := gateway.DecideTool(act.rules, name)
	all, _ := gateway.DecideTool(act.rules, "tool:*")
	return dec == gateway.Refuse || all == gateway.Refuse
}
