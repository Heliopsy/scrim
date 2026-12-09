// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/heliopsy/scrim/internal/catalog"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/projectscan"
	"github.com/heliopsy/scrim/internal/providercred"
	"github.com/heliopsy/scrim/internal/secret"
)

// EnvironmentPlaceholders gives secret-looking inherited variables
// placeholders (specs/credential-injection "Secrets in the environment").
var EnvironmentPlaceholders = config.Register(config.Spec[bool]{
	Key: "run.environment-placeholders",
	Description: "The stricter mode for the environment: give the agent a placeholder in place of each inherited " +
		"environment variable whose name says it holds a secret (GITHUB_TOKEN, HCLOUD_TOKEN, ...), injected toward " +
		"the hosts it is bound to. Off (the default), the variables keep their values. Either way, with the value " +
		"rules of run.scan-project, their values are registered for redaction and watched on egress like project " +
		"values; variables scrim run sets or removes itself, SCRIM_* and the provider key variables an agent sends its " +
		"own key in are left alone. scrim run refuses to start the agent when the values cannot be registered. Read " +
		"when scrim run starts. See docs/run.md.",
	Flag: true,
})

// envValueFile is the file part of an environment value's name
// (`$env#<NAME>`, reference project://$env#<NAME>).
const envValueFile = "$env"

// EnvValue is one inherited variable the agent sees as a placeholder: its
// name and where its value is injected. It never holds the value.
type EnvValue struct {
	Name  string   `json:"name"`
	Hosts []string `json:"hosts,omitempty"`
	Via   string   `json:"via,omitempty"`
}

// String is the line scrim run prints for the variable.
func (e EnvValue) String() string {
	if len(e.Hosts) == 0 {
		return e.Name + ": unbound, redacted and injected nowhere"
	}
	return fmt.Sprintf("%s: injected toward %s (from %s)", e.Name, strings.Join(e.Hosts, ", "), e.Via)
}

// providerKeyVar reports a variable an agent sends its own provider key
// in, or one scrim run removes when it holds that provider's credential:
// scrim's LLM proxy handles those, so they are left as they are.
func providerKeyVar(name string) bool {
	for _, k := range providercred.Kinds {
		if slices.Contains(k.Env, name) || slices.Contains(k.Clear, name) {
			return true
		}
	}
	return false
}

// secretEnv lists, by name, the inherited variables whose value is
// registered and replaced by a placeholder: names that look secret with a
// value the project scan would register, minus what the plan sets or
// removes, scrim's own variables and the provider key variables. Each
// carries the host inferred from its name as a hint. It keeps no value.
func secretEnv(plan *Plan, environ []string) []EnvValue {
	taken := map[string]bool{}
	for _, v := range plan.Set {
		taken[v.Name] = true
	}
	for _, n := range plan.Unset {
		taken[n] = true
	}
	env := envMap(environ)
	names := make([]string, 0, len(env))
	for n := range env {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []EnvValue
	for _, n := range names {
		if taken[n] || strings.HasPrefix(n, "SCRIM_") || providerKeyVar(n) || !projectscan.SecretKey(n) {
			continue
		}
		b := []byte(env[n])
		ok := projectscan.SecretValue(n, b)
		secret.WipeBytes(b)
		if !ok {
			continue
		}
		e := EnvValue{Name: n}
		if h, via := catalog.InferHost(projectscan.NormKey(n), nil); h != "" {
			e.Hosts, e.Via = []string{h}, via+" (environment)"
		}
		out = append(out, e)
	}
	return out
}

// envValues reads the values of the listed variables from the inherited
// environment again, for one registration; the caller wipes them.
func (p *Prepared) envValues() []localapi.NamedValue {
	if len(p.envVars) == 0 {
		return nil
	}
	env := envMap(p.opts.environ())
	out := make([]localapi.NamedValue, 0, len(p.envVars))
	for _, e := range p.envVars {
		out = append(out, localapi.NamedValue{Name: envValueFile + "#" + e.Name,
			Value: secret.FromString(env[e.Name]), Hosts: e.Hosts, Via: e.Via})
	}
	return out
}

// envRefusal is the hint a refused registration adds for the environment.
func (p *Prepared) envRefusal() string {
	if len(p.envVars) == 0 {
		return ""
	}
	return "; unset the variables or set run.scan-project=false to skip them"
}

// registerEnvironment registers the environment values when no project
// registration carried them (no project, nothing found in it or no scan).
func (p *Prepared) registerEnvironment(ctx context.Context) error {
	if len(p.envVars) == 0 || p.envApplied || p.opts.dry() || p.client == nil {
		return nil
	}
	_, env, err := p.register(ctx, p.project)
	if err != nil {
		return refused("registering the secret values of environment variables failed: %v (unset the variables to skip them)", err)
	}
	p.applyEnv(env, true)
	return nil
}

// applyEnv gives the agent each variable's placeholder: the catalog's
// declared one, else the format-preserving one, else the bracket form, as
// the overlay writes into files. registered says the daemon was asked; reg
// is nil from a daemon too old to answer with placeholders, or in a dry run.
func (p *Prepared) applyEnv(reg []localapi.RegisteredValue, registered bool) {
	p.envApplied = true
	if len(p.envVars) == 0 || !p.opts.EnvironmentPlaceholders {
		return
	}
	plan := p.Plan
	if registered && reg == nil {
		plan.Warnings = append(plan.Warnings, "secret-looking environment variables keep their values: this scrim does not return placeholders for them (an older version); restart it")
		return
	}
	for i, e := range p.envVars {
		v := Var{Name: e.Name, Value: "<placeholder>"}
		if reg != nil {
			rv := reg[i]
			ph := rv.Declared
			if ph == "" {
				ph = rv.Shaped
			}
			if ph == "" {
				ph = rv.Placeholder
			}
			if ph == "" {
				// Never the value: a variable the daemon gave no
				// placeholder is removed.
				plan.Unset = append(plan.Unset, e.Name)
				plan.Warnings = append(plan.Warnings, e.Name+" from your environment is removed: scrim returned no placeholder for its value")
				continue
			}
			v.template = ph
			e.Hosts, e.Via = rv.Hosts, rv.Via
		}
		v.Why = "secret-looking variable from your environment, as a placeholder: " + strings.TrimPrefix(e.String(), e.Name+": ")
		plan.Set = append(plan.Set, v)
		plan.Environment = append(plan.Environment, e)
	}
	sort.Strings(plan.Unset)
}
