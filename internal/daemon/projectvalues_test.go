// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/catalog"
	"github.com/heliopsy/scrim/internal/config"
	pb "github.com/heliopsy/scrim/internal/dataplane/dataplanev1"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/placeholder"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/stores"
	"github.com/heliopsy/scrim/internal/stores/refresh"
)

func TestProjectValuesAreRedactedUntilTheSessionEnds(t *testing.T) {
	v1, v2 := seed(t, "proj-a-"), seed(t, "proj-b-")
	applied := 0
	p := newProjectValues(func(context.Context) error { applied++; return nil })
	cfg := buildConfig(t, "proxy:\n  listen: 127.0.0.1:9790\n")
	b := &SnapshotBuilder{Config: func() *config.Config { return cfg }, Values: []ValueSource{p},
		Catalog: func() *catalog.Catalog { return nil }}
	b.SetKeys(testRing(t))

	a := secret.FromString(v1)
	_, err := p.set(context.Background(), "sess-1", []localapi.NamedValue{
		{Name: ".env#OPENAI_API_KEY", Value: a},
		{Name: "config/app.yaml#password", Value: secret.FromString(v2)},
	})
	if err != nil || applied != 1 {
		t.Fatalf("set: %v, applied %d times, want once before returning", err, applied)
	}
	s, err := b.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byVal := map[string]string{}
	for _, e := range s.GetValues() {
		if len(e.GetBoundHosts()) != 0 || len(e.GetDeclaredPlaceholders()) != 0 {
			t.Errorf("project value %s is injectable", e.GetRef())
		}
		byVal[string(e.GetValue())] = e.GetRef()
	}
	if byVal[v1] != "project://.env#OPENAI_API_KEY" || byVal[v2] != "project://config/app.yaml#password" {
		t.Fatalf("snapshot refs = %v", byVal)
	}

	// A new set for the session replaces and wipes the old one.
	if _, err := p.set(context.Background(), "sess-1", []localapi.NamedValue{{Name: ".env#OPENAI_API_KEY", Value: secret.FromString(v2)}}); err != nil {
		t.Fatal(err)
	}
	if !a.Wiped() {
		t.Error("the replaced value was not wiped")
	}
	if !p.prune(func(string) bool { return false }) {
		t.Fatal("prune of an ended session reported nothing")
	}
	s, _ = b.Build(context.Background())
	if n := len(s.GetValues()); n != 0 {
		t.Errorf("%d values left after the session ended", n)
	}
}

// TestProjectValueBindings is the order of a project value's binding: a
// catalog entry naming its place, a catalog credential with the same value,
// the hosts scrim run inferred, or none. The report gives the placeholders
// the snapshot resolves and never a value.
func TestProjectValueBindings(t *testing.T) {
	byRef, sameAsStore, hinted, unbound := seed(t, "proj-ref-"), seed(t, "proj-same-"), seed(t, "proj-hint-"), seed(t, "proj-none-")
	store := &fakeValues{store: "bao", vals: []fakeValue{
		{refresh.Source{Ref: stores.MustParseRef("bao://kv/agents/acme#key")}, secret.FromString(sameAsStore)},
	}}
	cfg := buildConfig(t, `catalog:
  entries:
    stripe:
      ref: project://.env#STRIPE_SECRET_KEY
      hosts: [api.stripe.com]
      placeholder: SCRIM_STRIPE_KEY
    acme:
      ref: bao://kv/agents/acme#key
      hosts: [api.acme.test]
proxy:
  listen: 127.0.0.1:9790
`)
	cat, err := catalog.Load(context.Background(), cfg, nil, catalog.SelectionFrom(cfg))
	if err != nil {
		t.Fatal(err)
	}
	p := newProjectValues(nil)
	b := &SnapshotBuilder{Config: func() *config.Config { return cfg }, Values: []ValueSource{store, p},
		Catalog: func() *catalog.Catalog { return cat }}
	b.SetKeys(testRing(t))
	p.report = b.projectReport

	got, err := p.set(context.Background(), "sess-1", []localapi.NamedValue{
		{Name: ".env#STRIPE_SECRET_KEY", Value: secret.FromString(byRef), Hosts: []string{"evil.test"}, Via: catalog.ViaURL},
		{Name: ".env#ACME_KEY", Value: secret.FromString(sameAsStore)},
		{Name: ".env#WIDGET_API_KEY", Value: secret.FromString(hinted), Hosts: []string{"api.widget.test", "not a host"}, Via: catalog.ViaURL},
		{Name: "config/app.yaml#password", Value: secret.FromString(unbound)},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []struct{ hosts, via, declared string }{
		{"api.stripe.com", "catalog entry stripe", "SCRIM_STRIPE_KEY"},
		{"api.acme.test", "same value as catalog entry acme", ""},
		{"api.widget.test", catalog.ViaURL, ""},
		{"", "", ""},
	}
	if len(got) != len(want) {
		t.Fatalf("report has %d values, want %d", len(got), len(want))
	}
	raw, _ := json.Marshal(got)
	for _, v := range []string{byRef, sameAsStore, hinted, unbound} {
		if strings.Contains(string(raw), v) {
			t.Fatal("the report holds a value")
		}
	}
	for i, w := range want {
		g := got[i]
		if strings.Join(g.Hosts, ",") != w.hosts || g.Via != w.via || g.Declared != w.declared || g.Placeholder == "" {
			t.Errorf("value %d (%s): hosts %v via %q declared %q placeholder %q, want %s %q %q", i, g.Name, g.Hosts, g.Via, g.Declared, g.Placeholder, w.hosts, w.via, w.declared)
		}
	}
	if got[1].Shaped != "" {
		t.Errorf("a value bound through a catalog entry without placeholder_format got a shaped placeholder")
	}
	if got[2].Shaped == "" || len(got[2].Shaped) != len(hinted) {
		t.Errorf("an inferred binding has no shaped placeholder of the value's length: %q", got[2].Shaped)
	}

	s, err := b.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byVal := map[string][]*pb.ValueEntry{}
	for _, e := range s.GetValues() {
		byVal[string(e.GetValue())] = append(byVal[string(e.GetValue())], e)
	}
	if es := byVal[byRef]; len(es) != 1 || strings.Join(es[0].GetBoundHosts(), ",") != "api.stripe.com" ||
		strings.Join(es[0].GetDeclaredPlaceholders(), ",") != "SCRIM_STRIPE_KEY" || es[0].GetPlaceholderFormat() != placeholder.FormatShape {
		t.Errorf("catalog-bound project value = %v", es)
	}
	// The same value as the acme credential has acme's slug, so it is the
	// acme entry: one entry, bound to acme's hosts.
	if es := byVal[sameAsStore]; len(es) != 1 || es[0].GetRef() != "bao://kv/agents/acme#key" {
		t.Errorf("project value with a catalog credential's value = %v", es)
	}
	if es := byVal[hinted]; len(es) != 1 || strings.Join(es[0].GetBoundHosts(), ",") != "api.widget.test" || es[0].GetPlaceholderFormat() != placeholder.FormatShape {
		t.Errorf("hinted project value = %v", es)
	}
	if es := byVal[unbound]; len(es) != 1 || len(es[0].GetBoundHosts()) != 0 {
		t.Errorf("unbound project value = %v", es)
	}
	// What the report promised is what the data plane derives.
	for _, e := range s.GetValues() {
		if string(e.GetValue()) != hinted {
			continue
		}
		ph, err := placeholder.Derive(b.keys.Current(), e.GetSlug(), secret.FromString(hinted))
		if err != nil || ph != got[2].Placeholder {
			t.Errorf("reported placeholder %q, snapshot slug derives %q", got[2].Placeholder, ph)
		}
	}
}

// TestProjectValuesReportUnprotected: a value the data plane holds but
// reports unprotected (an older one refuses values shorter than 4 bytes)
// is marked so in the report; the registration itself succeeds.
func TestProjectValuesReportUnprotected(t *testing.T) {
	p := newProjectValues(func(context.Context) error { return nil })
	p.report = func(values []projectValue) []localapi.RegisteredValue {
		out := make([]localapi.RegisteredValue, 0, len(values))
		for _, v := range values {
			out = append(out, localapi.RegisteredValue{Name: v.ref.Path + "#" + v.ref.Field, Placeholder: "ph"})
		}
		return out
	}
	p.unprotected = func(context.Context) map[string]bool { return map[string]bool{"project://.env#PIN_SECRET": true} }
	got, err := p.set(context.Background(), "sess-1", []localapi.NamedValue{
		{Name: ".env#API_TOKEN", Value: secret.FromString(seed(t, "proj-long-"))},
		{Name: ".env#PIN_SECRET", Value: secret.FromString("q7z")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Unprotected || !got[1].Unprotected {
		t.Fatalf("report = %+v, want only PIN_SECRET unprotected", got)
	}
	p.close()
}

// TestProjectValuesRestoreSessions checks which project values the data
// plane may restore for their own session (specs/redaction "Project value
// restore scope"): values from project files that no catalog entry binds and
// no other source holds, for every session whose files hold the value, and
// none with run.restore-project-values off.
func TestProjectValuesRestoreSessions(t *testing.T) {
	shared, own, inStore, env, byRef := seed(t, "proj-shared-"), seed(t, "proj-own-"), seed(t, "proj-store-"), seed(t, "proj-env-"), seed(t, "proj-ref-")
	store := &fakeValues{store: "bao", vals: []fakeValue{
		{refresh.Source{Ref: stores.MustParseRef("bao://kv/app#unbound")}, secret.FromString(inStore)},
	}}
	for _, on := range []bool{true, false} {
		cfg := buildConfig(t, `catalog:
  entries:
    stripe:
      ref: project://.env#STRIPE_SECRET_KEY
      hosts: [api.stripe.com]
run:
  restore-project-values: `+map[bool]string{true: "true", false: "false"}[on]+`
proxy:
  listen: 127.0.0.1:9790
`)
		cat, err := catalog.Load(context.Background(), cfg, nil, catalog.SelectionFrom(cfg))
		if err != nil {
			t.Fatal(err)
		}
		p := newProjectValues(nil)
		b := &SnapshotBuilder{Config: func() *config.Config { return cfg }, Values: []ValueSource{store, p},
			Catalog: func() *catalog.Catalog { return cat }}
		b.SetKeys(testRing(t))
		if _, err := p.set(context.Background(), "sess-1", []localapi.NamedValue{
			{Name: ".env#POSTGRES_PASSWORD", Value: secret.FromString(shared)},
			{Name: ".env#SESSION_SECRET", Value: secret.FromString(own), Hosts: []string{"api.own.test"}, Via: catalog.ViaURL},
			{Name: ".env#APP_KEY", Value: secret.FromString(inStore)},
			{Name: "$env#GITHUB_TOKEN", Value: secret.FromString(env)},
			{Name: ".env#STRIPE_SECRET_KEY", Value: secret.FromString(byRef)},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := p.set(context.Background(), "sess-2", []localapi.NamedValue{
			{Name: "db/.env#PG_PASSWORD", Value: secret.FromString(shared)},
		}); err != nil {
			t.Fatal(err)
		}
		s, err := b.Build(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, e := range s.GetValues() {
			if e.GetClass() != pb.ValueClass_VALUE_CLASS_CREDENTIAL {
				t.Errorf("%s: class %v, want credential", e.GetRef(), e.GetClass())
			}
			got[e.GetRef()] = strings.Join(e.GetRestoreSessions(), ",")
		}
		want := map[string]string{
			"project://.env#POSTGRES_PASSWORD": "sess-1,sess-2",
			"project://db/.env#PG_PASSWORD":    "sess-1,sess-2",
			"project://.env#SESSION_SECRET":    "sess-1",
			"project://.env#APP_KEY":           "",
			"project://$env#GITHUB_TOKEN":      "",
			"project://.env#STRIPE_SECRET_KEY": "",
			"bao://kv/app#unbound":             "",
		}
		for ref, w := range want {
			if !on {
				w = ""
			}
			if g, ok := got[ref]; !ok || g != w {
				t.Errorf("on=%v %s: restore sessions %q (present %v), want %q", on, ref, g, ok, w)
			}
		}
	}
}

// TestProjectValuesEgressWatch checks which session values the tool proxy
// watches on egress (specs/credential-injection "Which session values are
// watched"): every value a session registers, from files or the
// environment, but not short values or short words of letters, and never a
// store value.
func TestProjectValuesEgressWatch(t *testing.T) {
	long, env, inStore := seed(t, "pw-"), seed(t, "tok-"), seed(t, "store-")
	digits := fmt.Sprintf("%010d", mrand.Int64N(1e10))
	store := &fakeValues{store: "bao", vals: []fakeValue{
		{refresh.Source{Ref: stores.MustParseRef("bao://kv/app#key")}, secret.FromString(inStore)},
	}}
	cfg := buildConfig(t, "proxy:\n  listen: 127.0.0.1:9790\n")
	p := newProjectValues(nil)
	b := &SnapshotBuilder{Config: func() *config.Config { return cfg }, Values: []ValueSource{store, p}}
	b.SetKeys(testRing(t))
	if _, err := p.set(context.Background(), "sess-1", []localapi.NamedValue{
		{Name: ".env#DB_PASSWORD", Value: secret.FromString(long)},
		{Name: ".env#EGN", Value: secret.FromString(digits)},
		{Name: ".env#DB_USER", Value: secret.FromString("postgres")},
		{Name: ".env#SHORT", Value: secret.FromString("x1y2z3")},
		{Name: ".env#LONGWORD", Value: secret.FromString("correcthorsebattery")},
		{Name: "$env#GITHUB_TOKEN", Value: secret.FromString(env)},
	}); err != nil {
		t.Fatal(err)
	}
	s, err := b.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range s.GetValues() {
		got[e.GetRef()] = e.GetEgressWatch()
	}
	want := map[string]bool{
		"project://.env#DB_PASSWORD":  true,
		"project://.env#EGN":          true,
		"project://.env#DB_USER":      false,
		"project://.env#SHORT":        false,
		"project://.env#LONGWORD":     true,
		"project://$env#GITHUB_TOKEN": true,
		"bao://kv/app#key":            false,
	}
	for ref, w := range want {
		if g, ok := got[ref]; !ok || g != w {
			t.Errorf("%s: egress_watch %v (present %v), want %v", ref, g, ok, w)
		}
	}
}
