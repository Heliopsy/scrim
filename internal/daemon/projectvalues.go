// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/stores"
	"github.com/heliopsy/scrim/internal/stores/refresh"
)

// projectValueStore is the store name project values carry in the snapshot,
// and ProjectScheme the scheme of their references
// (project://<file>#<key>). Neither is a configured store: the references
// only name where a value was found, so placeholders and audit entries say
// so. A project value is injected only toward the hosts its binding names
// (projectbind.go): a catalog entry for its reference or its value, or the
// hosts scrim run inferred from the project.
const (
	projectValueStore = "scrim-project"
	ProjectScheme     = stores.ProjectScheme
)

// projectValues holds the values `scrim run` found in each session's
// project files (specs/credential-injection "Secrets in project files"),
// until the session ends. The copies live in memory only and are wiped when
// replaced, when the session ends and on Close.
type projectValues struct {
	mu       sync.Mutex
	sessions map[string][]projectValue
	// apply pushes a snapshot holding the current set and returns once the
	// data plane applied it.
	apply func(ctx context.Context) error
	// report describes a session's values once they are applied; nil
	// reports nothing.
	report func(values []projectValue) []localapi.RegisteredValue
	// unprotected returns the references the data plane holds but does
	// not redact (an older data plane refuses values shorter than 4
	// bytes); nil asks nothing.
	unprotected func(ctx context.Context) map[string]bool
}

type projectValue struct {
	ref stores.Ref
	v   secret.Value
	// hints are the hosts scrim run inferred for the value, used when the
	// catalog binds it to none; via says how it inferred them.
	hints []string
	via   string
	// session is the `scrim run` session that registered the value.
	session string
}

func newProjectValues(apply func(ctx context.Context) error) *projectValues {
	return &projectValues{sessions: map[string][]projectValue{}, apply: apply}
}

// Store implements ValueSource.
func (p *projectValues) Store() string { return projectValueStore }

// EachValue implements ValueSource.
func (p *projectValues) EachValue(fn func(refresh.Source, secret.Value)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ids := make([]string, 0, len(p.sessions))
	for id := range p.sessions {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, v := range p.sessions[id] {
			fn(refresh.Source{Ref: v.ref}, v.v)
		}
	}
}

// eachProject calls fn for every project value with its hints, under the
// lock; fn must not keep v.
func (p *projectValues) eachProject(fn func(pv projectValue)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ids := make([]string, 0, len(p.sessions))
	for id := range p.sessions {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, v := range p.sessions[id] {
			fn(v)
		}
	}
}

// set replaces a session's values (taking ownership of them) and applies
// the new snapshot before returning, so the agent's first request is
// already redacted. It returns each value's placeholders and binding.
func (p *projectValues) set(ctx context.Context, session string, values []localapi.NamedValue) ([]localapi.RegisteredValue, error) {
	if session == "" {
		for _, v := range values {
			v.Value.Wipe()
		}
		return nil, errors.New("project values need a session")
	}
	vs := make([]projectValue, 0, len(values))
	for _, v := range values {
		vs = append(vs, projectValue{ref: projectRef(v.Name), v: v.Value, hints: v.Hosts, via: v.Via, session: session})
	}
	p.mu.Lock()
	for _, old := range p.sessions[session] {
		old.v.Wipe()
	}
	if len(vs) == 0 {
		delete(p.sessions, session)
	} else {
		p.sessions[session] = vs
	}
	p.mu.Unlock()
	actx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if p.apply != nil {
		if err := p.apply(actx); err != nil {
			return nil, err
		}
	}
	if p.report == nil {
		return nil, nil
	}
	var unprotected map[string]bool
	if p.unprotected != nil {
		unprotected = p.unprotected(actx)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	vs = p.sessions[session]
	out := p.report(vs)
	for i := range out {
		if i < len(vs) && unprotected[vs[i].ref.String()] {
			out[i].Unprotected = true
		}
	}
	return out, nil
}

// watchedRef reports whether ref is one of session's values and is watched
// on egress.
func (p *projectValues) watchedRef(session, ref string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, v := range p.sessions[session] {
		if v.ref.String() != ref {
			continue
		}
		w := false
		_ = v.v.Expose(func(b []byte) error {
			w = watched(b)
			return nil
		})
		return w
	}
	return false
}

// projectRef is project://<file>#<key>; a name without a file or key falls
// back to project://values#<name>.
func projectRef(name string) stores.Ref {
	file, key, ok := strings.Cut(name, "#")
	file = strings.Trim(file, "/")
	if !ok || file == "" || key == "" || strings.Contains(file, "//") {
		return stores.Ref{Scheme: ProjectScheme, Path: "values", Field: strings.ReplaceAll(name, "#", "_")}
	}
	return stores.Ref{Scheme: ProjectScheme, Path: file, Field: key}
}

// end drops a session's values and reports whether it had any.
func (p *projectValues) end(session string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	vs, ok := p.sessions[session]
	for _, v := range vs {
		v.v.Wipe()
	}
	delete(p.sessions, session)
	return ok
}

// prune drops the values of sessions active reports as over.
func (p *projectValues) prune(active func(id string) bool) bool {
	p.mu.Lock()
	ids := make([]string, 0, len(p.sessions))
	for id := range p.sessions {
		ids = append(ids, id)
	}
	p.mu.Unlock()
	gone := false
	for _, id := range ids {
		if !active(id) && p.end(id) {
			gone = true
		}
	}
	return gone
}

func (p *projectValues) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, vs := range p.sessions {
		for _, v := range vs {
			v.v.Wipe()
		}
		delete(p.sessions, id)
	}
}

// sessionApprovals lists the pending approvals of one session for its
// scrim run's prompt.
func sessionApprovals(s *approval.Service) func(ctx context.Context, sessionID string) ([]localapi.PendingApproval, error) {
	return func(ctx context.Context, sessionID string) ([]localapi.PendingApproval, error) {
		as, err := s.List(ctx, state.ApprovalFilter{Status: state.ApprovalPending})
		if err != nil {
			return nil, err
		}
		var out []localapi.PendingApproval
		for _, a := range as {
			q := a.Request
			if q.Agent.Session != sessionID {
				continue
			}
			p := localapi.PendingApproval{ID: a.ID, Action: string(q.Action), Host: q.Host, Path: q.Path, Tool: q.Tool,
				Rule: a.Rule, Reason: a.Reason, Always: q.Action.IsEgress(), ExpiresAt: a.ExpiresAt}
			if !q.Ref.IsZero() {
				p.Ref = q.Ref.String()
			}
			out = append(out, p)
		}
		return out, nil
	}
}
