package api

// Whether what a package needs is met (packages.Needs), for all that shows it
// or acts on it: an integration, a saved agent and the package lists. It reads
// what control has already, the secret store and the runners' last reports, and
// asks no service and no machine. No package is known here by its name.

import (
	"errors"
	"sync"

	"github.com/staysup/agentbus/integration"
	"github.com/staysup/agentbus/packages"
	"github.com/staysup/agentbus/policy"
	"github.com/staysup/agentbus/queue"
)

// PackageNeeds is what a package needs, each with whether it is met now.
type PackageNeeds struct {
	Secret *SecretNeedNow  `json:"secret,omitempty" doc:"For an integration whose service takes a secret: how to get it. The secret is integration/<package>. Absent: the service takes none."`
	Runner []RunnerNeedNow `json:"runner,omitempty" doc:"What a runner's machine must have. AgentBus never installs it."`
	Policy *policy.Spec    `json:"policy,omitempty" doc:"For an agent: the policy lines its role needs, whole, so you see what an agent made from it may do before you make one. Absent: the agent keeps every line of the key that makes it."`
}

// SecretNeedNow is a package's secret need as it stands.
type SecretNeedNow struct {
	How string `json:"how" doc:"How a person gets the secret, in the package's own words."`
	Met *bool  `json:"met,omitempty" doc:"The integration is added and has a secret its calls can use. Absent for a caller who may not know which secrets are set, such as a Copy or Sandbox turn."`
}

// RunnerNeedNow is one runner need of a package as it stands.
type RunnerNeedNow struct {
	Name string `json:"name" doc:"What it is: a harness, such as codex, or another name, such as browseros."`
	How  string `json:"how" doc:"How a person installs it, in the package's own words."`
	Met  bool   `json:"met" doc:"A runner seen in the last minute reports it. Runners report harnesses only, so any other name is not met."`
}

// needsNow is what p needs, as c may see it, and why it is not ready: the first
// need that is not met, with the package's own how, or "" when all are. rec is
// the integration kept of an integration package, or nil. why may tell whether
// a secret is set, so who shows it checks seesSecrets. found is onRunners.
func (a *API) needsNow(c *caller, p packages.Package, rec *integration.Record, found func() (map[string]bool, error)) (now *PackageNeeds, why string) {
	n := p.Needs
	if n == nil {
		n = &packages.Needs{}
	}
	now = &PackageNeeds{Policy: n.Policy}
	if rec != nil {
		if err := a.edge().Usable(*rec); err != nil {
			why = err.Error() // a *integration.Refused: fixed words
			var ref *integration.Refused
			if errors.As(err, &ref) && ref.NoSecret && n.Secret != nil {
				why += ". " + n.Secret.How
			}
		}
	}
	if n.Secret != nil {
		now.Secret = &SecretNeedNow{How: n.Secret.How}
		if seesSecrets(c) {
			now.Secret.Met = shown(rec != nil && why == "")
		}
	}
	for _, r := range n.Runner {
		have, err := found()
		now.Runner = append(now.Runner, RunnerNeedNow{Name: r.Name, How: r.How, Met: have[r.Name]})
		switch {
		case why != "" || have[r.Name]:
		case err != nil:
			why = "the runners' reports could not be read, so whether one has " + r.Name + " is not known; try again"
		default:
			why = "no connected runner reports " + r.Name + ". " + r.How
		}
	}
	if p.Needs == nil {
		now = nil
	}
	return now, why
}

// onRunners reads the harnesses that the runners seen within queue.RunnerFresh
// reported as installed: once, when first asked for, and it waits for no
// report.
func (a *API) onRunners() func() (map[string]bool, error) {
	return sync.OnceValues(func() (map[string]bool, error) {
		if a.cfg.Queue == nil {
			return nil, nil
		}
		all, err := a.cfg.Queue.Runners(queue.DefaultTeam)
		if err != nil {
			return nil, err
		}
		have := map[string]bool{}
		for _, rn := range all {
			if rn.Caps == nil || a.cfg.Now().Sub(rn.Seen) > queue.RunnerFresh {
				continue
			}
			for _, row := range rn.Caps.CLIs {
				if row.Installed {
					have[row.Name] = true
				}
			}
		}
		return have, nil
	})
}

// integrationNeeds is needsNow of rec, kept, by the package that makes it.
func (a *API) integrationNeeds(c *caller, rec integration.Record) string {
	p, _ := a.cfg.Packages.Get(packages.KindIntegration, rec.Name)
	_, why := a.needsNow(c, p, &rec, a.onRunners())
	return why
}
