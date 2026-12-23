package integration

// The HTTP form: a path of a request/response API passed through as it is,
// with the secret added at the edge. It knows no protocol beyond HTTP:
// git's smart HTTP is never passed through here (the git form, git.go,
// streams it), its paths are refused when an integration is added, and an
// answer of git's own type is never passed on.

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/staysup/agentbus/redact"
)

// takenHeaders are the only headers of a turn's request a pass-through
// sends on: what the service needs to read the body. Never a credential.
var takenHeaders = []string{"Content-Type", "Accept", "Content-Encoding"}

// givenTypes are the only Content-Types of the service's answer a turn
// gets, as the service sent them with no parameter. No other header of the
// answer is passed on, and Cache-Control is AgentBus's own (review P1,
// 2026-12-21: a header's value could carry the secret back).
var givenTypes = []string{"application/json", "text/plain"}

// MaxTextAnswer bounds an answer, read whole to pass the redactor.
const MaxTextAnswer = 64 << 20

// MaxQuery bounds a pass-through's query.
const MaxQuery = 256

// Query says why a pass-through's query is refused, or "": short, and no
// parameter named as a secret.
func Query(raw string) string {
	if raw == "" {
		return ""
	}
	v, err := url.ParseQuery(raw)
	if err != nil || len(raw) > MaxQuery {
		return "the query must be short and well formed"
	}
	for k := range v {
		if redact.SecretName(k) {
			return "the query may not carry a credential; control adds the secret"
		}
	}
	return ""
}

// Body reads a pass-through's request body whole, bounded, as it came: an
// encoding goes on with it. It answers the body, or a refusal in fixed
// words.
func Body(in *http.Request) ([]byte, *Refused) {
	if in.Method == http.MethodGet {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(in.Body, MaxHTTPBody+1))
	if err != nil {
		return nil, &Refused{Why: "the request's body could not be read", NotSent: true}
	}
	if len(b) > MaxHTTPBody {
		return nil, &Refused{Why: "the request's body is larger than AgentBus passes on (256 MiB)", NotSent: true}
	}
	return b, nil
}

// Sent is what a pass-through sent back.
type Sent struct {
	Status int
	Bytes  int64
}

// Pass sends one pass-through request to rec's service, with the secret,
// and writes the answer to w. body is what Body read. err is a *Refused:
// when it says NotSent, nothing was written to w and the caller answers.
func (e *Edge) Pass(ctx context.Context, rec Record, rest, query string, in *http.Request, body []byte, w http.ResponseWriter) (Sent, error) {
	if rec.HTTP == nil {
		return Sent{}, &Refused{Why: "the integration has no HTTP form", NotSent: true}
	}
	n, version, err := e.secretFor(rec)
	if err != nil {
		return Sent{}, err
	}
	base, err := url.Parse(rec.HTTP.Endpoint)
	if err != nil || base.Host == "" {
		return Sent{}, &Refused{Why: "the integration's endpoint cannot be read", NotSent: true}
	}
	target := *base
	target.Path = strings.TrimSuffix(base.Path, "/") + "/" + rest
	target.RawPath = ""
	target.RawQuery = query
	var rd io.Reader = http.NoBody
	if body != nil {
		rd = bytes.NewReader(body)
	}
	// A new request: nothing of the turn's but the few headers its body
	// needs.
	out, err := http.NewRequestWithContext(ctx, in.Method, target.String(), rd)
	if err != nil {
		return Sent{}, &Refused{Why: "the call could not be made", NotSent: true}
	}
	for _, h := range takenHeaders {
		if v := in.Header.Get(h); v != "" && !strings.ContainsAny(v, "\r\n") {
			out.Header.Set(h, v)
		}
	}
	basic := ""
	if rec.HTTP.Auth == AuthBasic {
		basic = rec.HTTP.User
	}
	c := &carrier{edge: e, secret: n, version: version, host: base.Host, basic: basic, limit: MaxHTTPAnswer}
	resp, err := c.client().Do(out)
	if err != nil {
		return Sent{}, c.refusal(ctx, err)
	}
	defer resp.Body.Close()
	sent := func() Sent {
		c.mu.Lock()
		defer c.mu.Unlock()
		return Sent{Status: resp.StatusCode, Bytes: c.bytes}
	}
	// A non-2xx answer reaches the turn as fixed words with its status,
	// never the service's body, which could quote the secret.
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		why := refusedBy(resp.StatusCode)
		if why == "" {
			why = "the integration's service answered " + strconv.Itoa(resp.StatusCode) + " " + http.StatusText(resp.StatusCode)
		}
		return sent(), &Refused{Why: why, Status: resp.StatusCode}
	}
	media, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	media = strings.ToLower(strings.TrimSpace(media))
	if strings.HasPrefix(media, "application/x-git-") {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return sent(), &Refused{Why: "the service answered with git's smart HTTP, which an HTTP form never passes on", Status: http.StatusBadGateway}
	}
	if !slices.Contains(givenTypes, media) {
		media = ""
	}
	// The answer is read whole, bounded, and checked first. One the
	// redactor would change is not passed on: a service that sends a
	// credential back is not trusted with the turn.
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxTextAnswer+1))
	if err != nil {
		r := c.refusal(ctx, err)
		r.Status = http.StatusBadGateway
		return sent(), r
	}
	if len(b) > MaxTextAnswer {
		return sent(), &Refused{Why: "the integration's answer is larger than AgentBus passes on (64 MiB)", Status: http.StatusBadGateway}
	}
	if redact.String(string(b)) != string(b) {
		return sent(), &Refused{Why: "the integration's answer holds what looks like a credential, so AgentBus did not pass it on", Status: http.StatusBadGateway}
	}
	setGiven(w, media)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(b)
	return sent(), nil
}

// setGiven sets the only headers a turn's answer gets: the type, when it is
// one of givenTypes, and AgentBus's own Cache-Control.
func setGiven(w http.ResponseWriter, media string) {
	if media != "" {
		w.Header().Set("Content-Type", media)
	}
	w.Header().Set("Cache-Control", "no-cache")
}

// PassArgs are what a pass-through does, as the arguments its gate decides
// on and an approval shows: the path. Never a header or the body's data.
func PassArgs(rest string) map[string]any {
	return map[string]any{"path": rest}
}
