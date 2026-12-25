package api

// /api/v0/packages: the packages control serves, read and checked. A
// package is a named, versioned definition, a shortcut for the fields of
// one kind's create request (package packages). Adding one is that kind's
// own create with from: POST /api/v0/agents {"from": {"package": ...}}.

import (
	"errors"
	"io"
	"net/http"

	"github.com/staysup/agentbus/integration"
	"github.com/staysup/agentbus/packages"
)

// PackageList is the answer to GET /api/v0/packages.
type PackageList struct {
	Packages []PackageFacts `json:"packages"`
}

// PackageFacts is one package as the list sends it: facts only. The whole
// package is read from GET /api/v0/packages/{kind}/{id}.
type PackageFacts struct {
	Kind    string        `json:"kind" doc:"Its kind: agent, integration or policy."`
	Package string        `json:"package" doc:"Its name, unique within its kind."`
	Title   string        `json:"title" doc:"What a person calls it, such as Founder."`
	Summary string        `json:"summary" doc:"The first line of its description."`
	Version int           `json:"version" doc:"Its version: a whole number from 1."`
	Source  string        `json:"source" doc:"Where it comes from: builtin (from the registry repository, bundled into this release) or framework (a policy preset every build carries)."`
	Uses    []string      `json:"uses,omitempty" doc:"Other things it expects, each as kind/name, such as program/start_agent."`
	Needs   *PackageNeeds `json:"needs,omitempty" doc:"What it needs, each with how to meet it and whether it is met now, and an agent's policy lines. None has to be met to add it. Absent: it needs nothing."`
}

// PackageChecked is the answer to POST /api/v0/packages/check.
type PackageChecked struct {
	Valid    bool              `json:"valid" doc:"The package passes the check: adding it would be refused only for what the caller sends."`
	Field    string            `json:"field,omitempty" doc:"When not valid: the field the refusal is about, such as spec.harness or inputs.properties.model.type. Absent for the file as a whole (not YAML or JSON, too long)."`
	Error    string            `json:"error,omitempty" doc:"When not valid: why, in words fit for the person."`
	Package  *packages.Package `json:"package,omitempty" doc:"When valid: the package as control reads it, without a source."`
	Warnings []string          `json:"warnings,omitempty" doc:"When valid, for a policy or an agent's needs: what of its lines matches nothing in this release, such as an action or a type AgentBus does not know. A line that names something unknown is kept, never refused."`
}

// PackageFrom is from on POST /api/v0/agents: the package to start from.
type PackageFrom struct {
	Package string `json:"package" doc:"The name of an agent package, as GET /api/v0/packages?kind=agent lists it."`
}

const (
	noPackage    = "no such package"
	badPkgKind   = "kind must be agent, integration, policy or program"
	badPkgListed = "the query takes kind only"
)

func (a *API) listPackages(w http.ResponseWriter, r *http.Request) {
	if !noBody(w, r) {
		return
	}
	q := r.URL.Query()
	for k := range q {
		if k != "kind" {
			writeError(w, http.StatusBadRequest, badPkgListed)
			return
		}
	}
	kind := q.Get("kind")
	if len(q["kind"]) > 1 || (kind != "" && !knownKind(kind)) {
		writeError(w, http.StatusBadRequest, badPkgKind)
		return
	}
	out, found := []PackageFacts{}, a.onRunners()
	for _, p := range a.cfg.Packages.List(kind) {
		var kept *integration.Record
		if p.Kind == packages.KindIntegration {
			if rec, ok := a.cfg.Integrations.Get(p.Package); ok { // a nil store has none
				kept = &rec
			}
		}
		needs, _ := a.needsNow(callerOf(r), p, kept, found)
		out = append(out, PackageFacts{Kind: p.Kind, Package: p.Package, Title: p.Title, Summary: p.FirstLine(),
			Version: p.Version, Source: p.Source, Uses: p.Uses, Needs: needs})
	}
	writeJSON(w, http.StatusOK, PackageList{out})
}

func (a *API) getPackage(w http.ResponseWriter, r *http.Request, name string) {
	if !noBody(w, r) {
		return
	}
	p, ok := a.cfg.Packages.Get(r.PathValue("kind"), name)
	if !ok {
		writeError(w, http.StatusNotFound, noPackage)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (a *API) checkPackage(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		writeError(w, http.StatusRequestEntityTooLarge, "a package is at most 64 KiB")
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, "the body could not be read")
		return
	}
	// It stores nothing, but as every call but a GET it answers only a
	// caller whose key is still live once the call is in.
	var p packages.Package
	live := a.withLive(r, func() error { p, err = packages.Parse(data); return nil })
	if writeRevoked(w, live) {
		return
	}
	if live != nil {
		a.internal(w)
		return
	}
	var bad *packages.Refusal
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, PackageChecked{Valid: true, Package: &p, Warnings: packages.Warnings(p)})
	case errors.As(err, &bad):
		writeJSON(w, http.StatusOK, PackageChecked{Field: bad.Field, Error: bad.Error()})
	default:
		a.internal(w)
	}
}

func knownKind(k string) bool {
	for _, x := range packages.Kinds() {
		if x == k {
			return true
		}
	}
	return false
}
