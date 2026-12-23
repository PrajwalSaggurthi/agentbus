package integration

// The git form: a turn's git reaches the service through a plain
// authenticated pass-through. The service keeps its own permissions and
// decides what is allowed (his decision, 2026-12-23): AgentBus adds the
// credential, keeps it out of the box and records the call. The bytes are
// passed on as they come, each way, and never read: no line, ref, pack or
// report of git's is parsed here, and no package of the module imports a git
// library (cmd/agentbus/layers_test.go).
//
// What is checked is HTTP's: the path is git's smart HTTP on one repository
// (GitRouteOf), each header taken from the turn has the one shape it may
// have, and an answer goes back only with the type git's service gives it.

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/staysup/agentbus/credentials"
)

// gitVia sends the git form's calls, each on a connection of its own: on a
// shared HTTP/2 one, a call whose service or turn stopped reading could hold
// up another's. No reply is asked for compressed, so none
// is unpacked here.
var gitVia = credentials.NewSender(credentials.SenderOptions{OwnConn: true, DisableCompression: true})

// The two services of git's smart HTTP.
const (
	gitFetch = "git-upload-pack"
	gitPush  = "git-receive-pack"
)

// gitBuffer is what one request holds of an answer at a time. The request's
// body is copied by net/http, in a buffer of its own of the same size.
const gitBuffer = 32 << 10

// GitRoute is what a turn's git asks of a repository, read from the
// request's method, path and query alone.
type GitRoute struct {
	Repo string // <owner>/<repo>, with no .git
	Push bool   // git-receive-pack; else git-upload-pack: a clone or a fetch
	Refs bool   // the refs list (GET info/refs); else the exchange (POST)
}

func (rt GitRoute) service() string {
	if rt.Push {
		return gitPush
	}
	return gitFetch
}

// gitName is an owner's or a repository's name.
var gitName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// GitRouteOf reads a request as git's smart HTTP: escapedPath is its path
// under the git form's, as it was sent. false for anything else, which is
// not passed on. No name is escaped, empty or holds "..", so the path that
// goes out is always <endpoint>/<owner>/<repo>.git/<git's own>.
func GitRouteOf(method, escapedPath, query string) (GitRoute, bool) {
	parts := strings.Split(escapedPath, "/")
	if len(parts) < 3 {
		return GitRoute{}, false
	}
	owner, repo := parts[0], strings.TrimSuffix(parts[1], ".git")
	if repo == parts[1] {
		return GitRoute{}, false
	}
	for _, n := range []string{owner, repo} {
		if !gitName.MatchString(n) || n == "." || strings.Contains(n, "..") {
			return GitRoute{}, false
		}
	}
	rt := GitRoute{Repo: owner + "/" + repo}
	switch rest := strings.Join(parts[2:], "/"); {
	case method == http.MethodGet && rest == "info/refs" && query == "service="+gitFetch:
		rt.Refs = true
	case method == http.MethodGet && rest == "info/refs" && query == "service="+gitPush:
		rt.Refs, rt.Push = true, true
	case method == http.MethodPost && rest == gitFetch && query == "":
	case method == http.MethodPost && rest == gitPush && query == "":
		rt.Push = true
	default:
		return GitRoute{}, false
	}
	return rt, true
}

// GitSent is what one request did: the service's status (0 when no answer
// came), and the bytes of the turn's body that went up and of the answer
// the turn got.
type GitSent struct {
	Status   int
	Up, Down int64
}

// gitProtocol is the one shape of Git-Protocol passed on.
var gitProtocol = regexp.MustCompile(`^version=[0-9]$`)

// gitHeaders are the headers taken from the turn's request, each checked:
// why is the refusal of one that git never sends.
func gitHeaders(in http.Header, rt GitRoute) (out http.Header, why string) {
	out = http.Header{}
	for _, h := range []string{"Content-Type", "Accept", "Content-Encoding", "Git-Protocol"} {
		if len(in.Values(h)) > 1 {
			return nil, "the request sends " + h + " more than once, which git never does"
		}
	}
	if !rt.Refs {
		want := "application/x-" + rt.service() + "-request"
		if in.Get("Content-Type") != want {
			return nil, "the request's Content-Type is not git's " + want
		}
		out.Set("Content-Type", want)
		switch enc := in.Get("Content-Encoding"); enc {
		case "":
		case "gzip":
			out.Set("Content-Encoding", enc)
		default:
			return nil, "the request's Content-Encoding is not gzip, the only one git sends"
		}
	}
	// A hint each: one of another shape is left out.
	if v := in.Get("Accept"); v == "*/*" || v == rt.answerType() {
		out.Set("Accept", v)
	}
	if v := in.Get("Git-Protocol"); gitProtocol.MatchString(v) {
		out.Set("Git-Protocol", v)
	}
	return out, ""
}

// answerType is the one Content-Type git's service answers rt with.
func (rt GitRoute) answerType() string {
	if rt.Refs {
		return "application/x-" + rt.service() + "-advertisement"
	}
	return "application/x-" + rt.service() + "-result"
}

// Fixed words of a git request's end.
const (
	gitMissing   = "the integration's service has no such repository, or the token cannot see it (404)"
	gitMoved     = "the integration's service sent the request elsewhere, and AgentBus follows no redirect: the repository may have been renamed or moved, or the integration's endpoint is not where the service serves git"
	gitNotGit    = "the integration's service answered with something that is not git's, such as a sign-in page"
	gitTurnGone  = "the request ended before the service's answer was whole: git closed it, or the turn or its token ended"
	gitCut       = "the service's answer ended before it was whole"
	gitUploadCut = "the request ended before its body was whole"
)

// gitRefusal is the status and the words of an answer that is not passed
// on. Never 401, which makes git ask for a user name and a password.
func gitRefusal(status int) *Refused {
	switch {
	case status == http.StatusUnauthorized:
		return &Refused{Why: refusedToken, Status: http.StatusBadGateway}
	case status == http.StatusForbidden:
		return &Refused{Why: refusedRequest, Status: http.StatusForbidden}
	case status == http.StatusNotFound:
		return &Refused{Why: gitMissing, Status: http.StatusNotFound}
	case status >= 300 && status <= 399:
		return &Refused{Why: gitMoved, Status: http.StatusBadGateway}
	case status >= 200 && status <= 299:
		return &Refused{Why: gitNotGit, Status: http.StatusBadGateway}
	}
	return &Refused{Why: strings.TrimSpace("the integration's service answered " + strconv.Itoa(status) + " " + http.StatusText(status)), Status: http.StatusBadGateway}
}

// Upload is the turn's body on its way up. It is read by a goroutine of its
// own and handed to the call through a pipe, so the call can end at any time
// (the service answered early, or went away) without a wait for a turn that
// has stopped sending, and without ending that read: a read of a server's
// request ended by a deadline cancels the request (net/http server.go,
// connReader.handleReadError), and the turn would lose its answer.
type Upload struct {
	body io.Reader
	pr   *io.PipeReader
	pw   *io.PipeWriter
	n    atomic.Int64  // what the call took
	cut  atomic.Bool   // the body ended before it was whole
	done chan struct{} // closed once body is read no more; nil: never read
}

// NewUpload is an upload of body. Stop it once the turn has its answer.
func NewUpload(body io.Reader) *Upload {
	u := &Upload{body: body}
	u.pr, u.pw = io.Pipe()
	return u
}

func (u *Upload) start() {
	u.done = make(chan struct{})
	go func() {
		defer close(u.done)
		_, err := io.CopyBuffer(struct{ io.Writer }{u.pw}, struct{ io.Reader }{u.body}, make([]byte, gitBuffer))
		if err != nil && err != io.ErrClosedPipe {
			u.cut.Store(true)
		}
		_ = u.pw.CloseWithError(err) // nil: the end of the body
	}()
}

func (u *Upload) Read(p []byte) (int, error) {
	n, err := u.pr.Read(p)
	u.n.Add(int64(n))
	return n, err
}

// Close ends the call's part: it takes no more.
func (u *Upload) Close() error { return u.pr.Close() }

// Stop ends the upload, and returns once the body is read no more. endRead
// ends a read of the body that waits; it is called only when one may.
func (u *Upload) Stop(endRead func()) {
	_ = u.Close()
	if u.done == nil {
		return
	}
	select {
	case <-u.done:
	default:
		endRead()
		<-u.done
	}
}

// Git passes one request of a turn's git to rec's service, with the secret,
// and its answer to w as it comes. err is a *Refused: with Cut the answer
// had begun and is not whole, so the caller ends the connection; without it
// nothing was written, and the caller answers Status with Why.
//
// up is in's body. Once Git returns nothing of it writes to w, and the
// service gets no more of the body; the caller stops up when it has answered.
//
// The secret is read once, as the request leaves, so a request under way
// goes on when the secret changes or the integration is removed.
func (e *Edge) Git(ctx context.Context, rec Record, rt GitRoute, in *http.Request, up *Upload, w http.ResponseWriter) (sent GitSent, err error) {
	if rec.Git == nil {
		return sent, &Refused{Why: "the integration has no git form", NotSent: true, Status: http.StatusNotFound}
	}
	headers, why := gitHeaders(in.Header, rt)
	if why != "" {
		return sent, &Refused{Why: why, NotSent: true, Status: http.StatusUnsupportedMediaType}
	}
	notSent := func(why string) (GitSent, error) {
		return GitSent{}, &Refused{Why: why, NotSent: true, Status: http.StatusBadGateway}
	}
	n, version, err := e.secretFor(rec)
	if err != nil {
		return notSent(err.Error()) // a *Refused: fixed words
	}
	base, err := url.Parse(rec.Git.Endpoint)
	if err != nil || base.Host == "" {
		return notSent("the integration's endpoint cannot be read")
	}
	repo := *base
	repo.Path = strings.TrimSuffix(base.Path, "/") + "/" + rt.Repo + ".git"
	method, target := http.MethodPost, repo.String()+"/"+rt.service()
	if rt.Refs {
		method, target = http.MethodGet, repo.String()+"/info/refs?service="+rt.service()
	}
	out, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return notSent("the call could not be made")
	}
	out.Header = headers
	if !rt.Refs && in.ContentLength != 0 {
		up.start()
		out.Body, out.ContentLength = up, in.ContentLength
	}
	defer func() {
		_ = up.Close() // nothing more of the turn's body goes up
		sent.Up = up.n.Load()
	}()
	c := &carrier{edge: e, own: gitVia, secret: n, version: version, host: base.Host, basic: rec.Git.User}
	resp, err := c.client().Do(out)
	if err != nil {
		r := c.refusal(ctx, err)
		if up.cut.Load() && ctx.Err() == nil {
			r = &Refused{Why: gitUploadCut}
		}
		r.Status = http.StatusBadGateway
		return sent, r
	}
	defer resp.Body.Close()
	sent.Status = resp.StatusCode
	enc := resp.Header.Get("Content-Encoding")
	if resp.StatusCode < 200 || resp.StatusCode > 299 || resp.Header.Get("Content-Type") != rt.answerType() || (enc != "" && enc != "identity") {
		return sent, gitRefusal(resp.StatusCode)
	}
	w.Header().Set("Content-Type", rt.answerType())
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(resp.StatusCode)
	flush := http.NewResponseController(w)
	buf := make([]byte, gitBuffer)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			wrote, werr := w.Write(buf[:n])
			sent.Down += int64(wrote)
			if werr != nil || flush.Flush() != nil {
				return sent, &Refused{Why: gitTurnGone, Cut: true}
			}
		}
		switch {
		case rerr == io.EOF:
			return sent, nil
		case rerr != nil && ctx.Err() != nil:
			return sent, &Refused{Why: gitTurnGone, Cut: true}
		case rerr != nil:
			return sent, &Refused{Why: gitCut, Cut: true}
		}
	}
}
