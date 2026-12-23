package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/staysup/agentbus/credentials"
	"github.com/staysup/agentbus/testwait"
)

// Only git's smart HTTP on <owner>/<repo>.git is a git route: anything else
// is not passed on, so no path leaves the endpoint's repositories.
func TestGitRouteOf(t *testing.T) {
	for _, c := range []struct {
		method, path, query string
		want                GitRoute
	}{
		{"GET", "o/r.git/info/refs", "service=git-upload-pack", GitRoute{Repo: "o/r", Refs: true}},
		{"GET", "o/r.git/info/refs", "service=git-receive-pack", GitRoute{Repo: "o/r", Refs: true, Push: true}},
		{"POST", "o/r.git/git-upload-pack", "", GitRoute{Repo: "o/r"}},
		{"POST", "my-org/.github.git/git-receive-pack", "", GitRoute{Repo: "my-org/.github", Push: true}},
	} {
		if got, ok := GitRouteOf(c.method, c.path, c.query); !ok || got != c.want {
			t.Errorf("%s %s?%s: %+v %v", c.method, c.path, c.query, got, ok)
		}
	}
	for _, c := range [][3]string{
		{"GET", "o/r.git/info/refs", ""}, // the dumb protocol
		{"GET", "o/r.git/HEAD", ""},
		{"GET", "o/r.git/objects/info/packs", ""},
		{"GET", "o/r.git/info/refs", "service=git-upload-archive"},
		{"GET", "o/r.git/info/refs", "service=git-upload-pack&x=1"},
		{"GET", "o/r.git/info/refs", "x=1&service=git-upload-pack"},
		{"POST", "o/r.git/info/refs", "service=git-upload-pack"},
		{"GET", "o/r.git/git-upload-pack", ""},
		{"POST", "o/r.git/git-upload-pack", "x=1"},
		{"POST", "o/r.git/git-upload-archive", ""},
		{"POST", "o/r.git/info/lfs/objects/batch", ""},
		{"POST", "o/r/git-upload-pack", ""},
		{"POST", "r.git/git-upload-pack", ""},
		{"POST", "a/o/r.git/git-upload-pack", ""},
		{"POST", "o/.git/git-upload-pack", ""},
		{"POST", "/r.git/git-upload-pack", ""},
		{"POST", "o//r.git/git-upload-pack", ""},
		{"POST", "o/r.git//git-upload-pack", ""},
		{"POST", "../r.git/git-upload-pack", ""},
		{"POST", "./r.git/git-upload-pack", ""},
		{"POST", "o/...git/git-upload-pack", ""},
		{"POST", "o/..r.git/git-upload-pack", ""},
		{"POST", "o/r.git/../x.git/git-upload-pack", ""},
		{"POST", "o%2Fx/r.git/git-upload-pack", ""},
		{"POST", "o/%2e%2e.git/git-upload-pack", ""},
		{"POST", "o/r%00.git/git-upload-pack", ""},
		{"POST", `o/r\x.git/git-upload-pack`, ""},
	} {
		if got, ok := GitRouteOf(c[0], c[1], c[2]); ok {
			t.Errorf("%s %s?%s is taken: %+v", c[0], c[1], c[2], got)
		}
	}
}

// gitEdge is an edge with marked kept, and a git integration at svc.
func gitEdge(t *testing.T, svc http.Handler) (*Edge, Record, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(svc)
	t.Cleanup(srv.Close)
	in := goodInput()
	in.Git.Endpoint = srv.URL + "/git"
	rec, err := Check(in)
	if err != nil {
		t.Fatal(err)
	}
	e := &Edge{Secrets: secrets(t), Version: "test"}
	return e, bound(t, e, rec), srv
}

var (
	refsRoute  = GitRoute{Repo: "o/r", Refs: true}
	fetchRoute = GitRoute{Repo: "o/r"}
	pushRoute  = GitRoute{Repo: "o/r", Push: true}
)

func gitRequest(rt GitRoute, body io.Reader) *http.Request {
	if rt.Refs {
		return httptest.NewRequest("GET", "/x", nil)
	}
	r := httptest.NewRequest("POST", "/x", body)
	r.Header.Set("Content-Type", "application/x-"+rt.service()+"-request")
	return r
}

func basicOf() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+marked))
}

// The request that goes out is a new one: git's four headers, the secret as
// Basic, and nothing else of the turn's; its body goes as it came, gzip too.
func TestGitSendsTheSecretAndFourHeaders(t *testing.T) {
	var got http.Header
	var at, body string
	e, rec, _ := gitEdge(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, at = r.Header.Clone(), r.Method+" "+r.URL.RequestURI()
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.Header().Set("Content-Type", map[bool]string{true: fetchRoute.answerType(), false: refsRoute.answerType()}[r.Method == "POST"])
		io.WriteString(w, "ANSWER")
	}))
	const packed = "\x1f\x8bnot really gzip, and never looked at"
	r := gitRequest(fetchRoute, strings.NewReader(packed))
	for k, v := range map[string]string{"Authorization": "Bearer TURNTOKEN", "Cookie": "s=TURNTOKEN", "X-Turn": "TURNTOKEN",
		"X-Forwarded-For": "TURNTOKEN", "User-Agent": "TURNTOKEN", "Referer": "TURNTOKEN", "Accept-Language": "TURNTOKEN",
		"Accept": fetchRoute.answerType(), "Content-Encoding": "gzip", "Git-Protocol": "version=2"} {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	sent, err := passGit(e, context.Background(), rec, fetchRoute, r, w)
	if err != nil || sent.Status != 200 || sent.Up != int64(len(packed)) || sent.Down != 6 || w.Body.String() != "ANSWER" {
		t.Fatalf("%+v %v %q", sent, err, w.Body.String())
	}
	if at != "POST /git/o/r.git/git-upload-pack" || body != packed {
		t.Fatalf("sent %q with %q", at, body)
	}
	want := map[string]string{"Authorization": basicOf(), "Accept": fetchRoute.answerType(), "Content-Type": "application/x-git-upload-pack-request",
		"Content-Encoding": "gzip", "Git-Protocol": "version=2", "User-Agent": "agentbus/test", "Content-Length": strconv.Itoa(len(packed)),
		"Connection": "close"} // net/http's own: a connection for each call
	for k, v := range got {
		if len(v) != 1 || want[k] != v[0] {
			t.Errorf("the service got the header %s", k)
		}
	}
	if len(got) != len(want) {
		t.Errorf("the service got %d headers, want %d", len(got), len(want))
	}

	// The refs list, with hints of another shape left out.
	r = gitRequest(refsRoute, nil)
	r.Header.Set("Accept", "TURNTOKEN")
	r.Header.Set("Git-Protocol", "version=2:TURNTOKEN")
	if _, err := passGit(e, context.Background(), rec, refsRoute, r, httptest.NewRecorder()); err != nil {
		t.Fatal(err)
	}
	if at != "GET /git/o/r.git/info/refs?service=git-upload-pack" || got.Get("Accept") != "" || got.Get("Git-Protocol") != "" {
		t.Fatalf("the refs list: %s, Accept %q, Git-Protocol %q", at, got.Get("Accept"), got.Get("Git-Protocol"))
	}
}

// A header git never sends so is refused before anything leaves.
func TestGitRefusesWhatGitNeverSends(t *testing.T) {
	calls := 0
	e, rec, _ := gitEdge(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	for name, change := range map[string]func(http.Header){
		"another type":     func(h http.Header) { h.Set("Content-Type", "application/json") },
		"another encoding": func(h http.Header) { h.Set("Content-Encoding", "br") },
		"a header twice":   func(h http.Header) { h.Add("Git-Protocol", "version=2"); h.Add("Git-Protocol", "version=1") },
	} {
		r := gitRequest(pushRoute, strings.NewReader("x"))
		change(r.Header)
		var ref *Refused
		if _, err := passGit(e, context.Background(), rec, pushRoute, r, httptest.NewRecorder()); !errors.As(err, &ref) || !ref.NotSent || ref.Status != 415 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if calls != 0 {
		t.Fatalf("%d calls left", calls)
	}
}

// Only a 2xx of git's own type comes back, with that type alone: a header or
// a cookie that carries the secret does not. Anything else is fixed words
// with a status that is never 401, and none of the service's own words.
func TestGitGivesBackOnlyGitsAnswer(t *testing.T) {
	elsewhere := 0
	away := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer away.Close()
	for _, c := range []struct {
		name   string
		status int
		ctype  string
		set    map[string]string
		want   int // 0: passed on
		words  string
	}{
		{"git's answer", 200, pushRoute.answerType(), nil, 0, ""},
		{"401", 401, "text/plain", nil, 502, "refused the token (401)"},
		{"401 of git's type", 401, pushRoute.answerType(), nil, 502, "refused the token (401)"},
		{"403", 403, "text/plain", nil, 403, "refused the request (403)"},
		{"404", 404, "text/html", nil, 404, "no such repository"},
		{"429", 429, "text/plain", nil, 502, "answered 429 Too Many Requests"},
		{"500", 500, pushRoute.answerType(), nil, 502, "answered 500"},
		{"301 to another host", 301, "text/html", map[string]string{"Location": away.URL + "/steal"}, 502, "follows no redirect"},
		{"307 to another host", 307, "text/html", map[string]string{"Location": away.URL + "/steal"}, 502, "follows no redirect"},
		{"a sign-in page", 200, "text/html; charset=utf-8", nil, 502, "not git's"},
		{"no type", 200, "", nil, 502, "not git's"},
		{"another git type", 200, fetchRoute.answerType(), nil, 502, "not git's"},
		{"a packed answer", 200, pushRoute.answerType(), map[string]string{"Content-Encoding": "gzip"}, 502, "not git's"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, rec, _ := gitEdge(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header()["Content-Type"] = nil
				if c.ctype != "" {
					w.Header().Set("Content-Type", c.ctype)
				}
				auth := r.Header.Get("Authorization")
				w.Header().Set("Set-Cookie", "t="+marked)
				w.Header().Set("X-You-Sent", auth)
				w.Header().Set("Www-Authenticate", `Basic realm="`+marked+`"`)
				for k, v := range c.set {
					w.Header().Set(k, v)
				}
				w.WriteHeader(c.status)
				if c.want == 0 {
					io.WriteString(w, "ANSWER")
					return
				}
				io.WriteString(w, "SERVICEWORDS "+auth)
			}))
			w := httptest.NewRecorder()
			sent, err := passGit(e, context.Background(), rec, pushRoute, gitRequest(pushRoute, strings.NewReader("BODY")), w)
			if sent.Status != c.status || sent.Up != 4 {
				t.Errorf("sent %+v", sent)
			}
			if c.want == 0 {
				h := w.Result().Header
				if err != nil || w.Body.String() != "ANSWER" || len(h) != 2 || h.Get("Content-Type") != c.ctype || h.Get("Cache-Control") != "no-cache" {
					t.Fatalf("%v, %d headers, %q", err, len(h), w.Body.String())
				}
				return
			}
			var ref *Refused
			if !errors.As(err, &ref) || ref.Status != c.want || !strings.Contains(ref.Why, c.words) || ref.Cut || ref.NotSent {
				t.Fatalf("%+v", ref)
			}
			if strings.Contains(ref.Why, "SERVICEWORDS") || strings.Contains(ref.Why, marked) || w.Body.Len() != 0 || len(w.Header()) != 0 {
				t.Fatal("the service's own answer came back")
			}
		})
	}
	if elsewhere != 0 {
		t.Fatalf("a redirect was followed %d times", elsewhere)
	}
}

// A request takes the version of the secret its integration is bound to:
// once the secret is set again or removed, nothing leaves.
func TestGitTakesOnlyTheSecretItIsBoundTo(t *testing.T) {
	calls := 0
	e, rec, _ := gitEdge(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	n, _ := SecretOf("gh")
	refused := func(what, words string) {
		t.Helper()
		var ref *Refused
		_, err := passGit(e, context.Background(), rec, refsRoute, gitRequest(refsRoute, nil), httptest.NewRecorder())
		if !errors.As(err, &ref) || !ref.NotSent || ref.Status != 502 || !strings.Contains(ref.Why, words) {
			t.Errorf("%s: %+v", what, ref)
		}
	}
	v, _ := credentials.NewValue([]byte("ghp_ANOTHERsecretVALUE0123456789abcdefXY"))
	if _, err := e.Secrets.(*credentials.Files).Set(n, v, credentials.Write{Expect: credentials.Expect{Any: true}}); err != nil {
		t.Fatal(err)
	}
	refused("set again", credentials.NotBound)
	if err := e.Secrets.(*credentials.Files).Remove(n, credentials.Write{Expect: credentials.Expect{Any: true}}); err != nil {
		t.Fatal(err)
	}
	refused("removed", "no secret integration/gh is set")
	if calls != 0 {
		t.Fatalf("%d calls left", calls)
	}
}

// An end that came before the answer was whole is told from a whole one, on
// either side, and so is a body that ended early: the service never reads
// that as whole.
func TestGitTellsACutFromAnEnd(t *testing.T) {
	t.Run("the service's answer", func(t *testing.T) {
		e, rec, _ := gitEdge(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", refsRoute.answerType())
			io.WriteString(w, "HALF")
			http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}))
		w := httptest.NewRecorder()
		sent, err := passGit(e, context.Background(), rec, refsRoute, gitRequest(refsRoute, nil), w)
		var ref *Refused
		if !errors.As(err, &ref) || !ref.Cut || ref.Why != gitCut || sent.Status != 200 || sent.Down != 4 {
			t.Fatalf("%+v %+v", sent, ref)
		}
	})
	t.Run("the turn's body", func(t *testing.T) {
		whole := make(chan bool, 1)
		e, rec, _ := gitEdge(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, err := io.Copy(io.Discard, r.Body)
			whole <- err == nil
		}))
		r := gitRequest(pushRoute, io.MultiReader(strings.NewReader("HALF"), errReader{io.ErrUnexpectedEOF}))
		r.ContentLength = -1
		sent, err := passGit(e, context.Background(), rec, pushRoute, r, httptest.NewRecorder())
		var ref *Refused
		if !errors.As(err, &ref) || ref.Why != gitUploadCut || sent.Status != 0 || sent.Up != 4 {
			t.Fatalf("%+v %+v", sent, ref)
		}
		if testwait.Recv(t, "the service's read of the body ends", whole) {
			t.Fatal("the service read half a push as a whole one")
		}
	})
	t.Run("the turn gone", func(t *testing.T) {
		asked := make(chan struct{})
		release := make(chan struct{})
		e, rec, _ := gitEdge(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", refsRoute.answerType())
			io.WriteString(w, "HALF")
			http.NewResponseController(w).Flush()
			close(asked)
			<-release
		}))
		t.Cleanup(func() { close(release) }) // before the server closes
		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-asked; cancel() }()
		_, err := passGit(e, ctx, rec, refsRoute, gitRequest(refsRoute, nil), httptest.NewRecorder())
		var ref *Refused
		if !errors.As(err, &ref) || ref.Status == 0 && !ref.Cut {
			t.Fatalf("%+v", ref)
		}
	})
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// zeros is a body of n bytes made as it is read.
func zeros(n int64) io.Reader { return io.LimitReader(zeroReader{}, n) }

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// discard is a turn's connection that keeps nothing of the answer.
type discard struct{ h http.Header }

func (d discard) Header() http.Header         { return d.h }
func (d discard) Write(p []byte) (int, error) { return len(p), nil }
func (d discard) WriteHeader(int)             {}
func (d discard) Flush()                      {}

// A request holds a small fixed buffer whatever its size: 256 MiB each way
// allocates under 2 MiB in all, service and test included. A body held
// whole, or unpacked, would be hundreds.
func TestGitHoldsNoBody(t *testing.T) {
	const size = 256 << 20
	e, rec, _ := gitEdge(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		if r.ContentLength < 0 && n != size {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", pushRoute.answerType())
		_, _ = io.CopyBuffer(struct{ io.Writer }{w}, zeros(size), make([]byte, 32<<10))
	}))
	run := func(size int64) {
		r := gitRequest(pushRoute, zeros(size))
		r.ContentLength = -1
		sent, err := passGit(e, context.Background(), rec, pushRoute, r, discard{http.Header{}})
		if err != nil || sent.Up != size || sent.Down != size {
			t.Fatalf("%+v %v", sent, err)
		}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	run(size)
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 2<<20 {
		t.Fatalf("%d MiB each way allocated %d KiB", size>>20, got>>10)
	} else {
		t.Logf("%d MiB each way allocated %d KiB", size>>20, got>>10)
	}
}

// An answer goes on as it comes, before the service has sent the rest, and
// before the turn's body is whole.
func TestGitStreamsAsItComes(t *testing.T) {
	first := make(chan struct{})
	e, rec, _ := gitEdge(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).EnableFullDuplex()
		w.Header().Set("Content-Type", pushRoute.answerType())
		io.WriteString(w, "one ")
		http.NewResponseController(w).Flush()
		b, _ := io.ReadAll(r.Body) // ends only once the turn has read "one "
		w.Write(b)
	}))
	pr, pw := io.Pipe()
	r := gitRequest(pushRoute, pr)
	r.ContentLength = -1
	w := &watched{h: http.Header{}, first: first}
	go func() {
		<-first
		io.WriteString(pw, "two")
		pw.Close()
	}()
	if _, err := passGit(e, context.Background(), rec, pushRoute, r, w); err != nil || w.b.String() != "one two" {
		t.Fatalf("%v %q", err, w.b.String())
	}
}

type watched struct {
	h     http.Header
	b     bytes.Buffer
	first chan struct{}
}

func (w *watched) Header() http.Header { return w.h }
func (w *watched) WriteHeader(int)     {}
func (w *watched) Write(p []byte) (int, error) {
	if w.b.Len() == 0 {
		defer close(w.first)
	}
	return w.b.Write(p)
}
func (w *watched) Flush() {}

// passGit is Git as its route calls it: with the request's body as the
// upload, stopped once Git has returned.
func passGit(e *Edge, ctx context.Context, rec Record, rt GitRoute, r *http.Request, w http.ResponseWriter) (GitSent, error) {
	up := NewUpload(r.Body)
	defer up.Stop(func() {
		if c, ok := r.Body.(io.Closer); ok {
			c.Close()
		}
	})
	return e.Git(ctx, rec, rt, r, up, w)
}

// A service that goes away while the turn has paused its upload ends the
// call at once, over TLS too: the call does not wait for the turn to send
// more.
func TestGitServiceGoneEndsAPausedUpload(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(secure), func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.ReadFull(r.Body, make([]byte, 4)); err != nil {
					t.Error(err)
				}
				panic(http.ErrAbortHandler) // no answer: the connection closes
			}))
			o := credentials.SenderOptions{OwnConn: true}
			if secure {
				srv.StartTLS()
				o.RootsPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
			} else {
				srv.Start()
			}
			defer srv.Close()
			in := goodInput()
			in.Git.Endpoint = srv.URL
			rec, err := Check(in)
			if err != nil {
				t.Fatal(err)
			}
			e := &Edge{Secrets: secrets(t), Version: "test", Via: credentials.NewSender(o)}
			rec = bound(t, e, rec)
			pr, pw := io.Pipe()
			defer pw.Close()
			go io.WriteString(pw, "PACK") // and no more
			r := gitRequest(pushRoute, pr)
			r.ContentLength = 1 << 20
			sent, err := passGit(e, context.Background(), rec, pushRoute, r, httptest.NewRecorder())
			var ref *Refused
			if !errors.As(err, &ref) || ref.Status != http.StatusBadGateway || ref.Why != unreachable || sent.Up != 4 {
				t.Fatalf("%+v %v", sent, err)
			}
		})
	}
}
