// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"crypto/subtle"
	"slices"

	"github.com/heliopsy/scrim/internal/catalog"
	pb "github.com/heliopsy/scrim/internal/dataplane/dataplanev1"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/placeholder"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/stores/refresh"
)

// Bindings of project values (specs/credential-injection "Project values are
// injected toward their bound hosts"). The overlay of `scrim run` shows the
// agent placeholders in place of the values in its project files, so a
// program that reads them sends a placeholder; the tool proxy swaps the value
// in toward the hosts its binding names, in this order:
//
//  1. a catalog entry whose reference names the value's place, for example
//     `ref: project://.env#STRIPE_SECRET_KEY` (or `project://.env` for every
//     key of the file);
//  2. a catalog entry bound to hosts whose current store value is the same
//     value: the project value then is that credential, with its name,
//     placeholders and hosts;
//  3. the hosts scrim run inferred from the project (a URL in the same file,
//     a known provider), as `scrim catalog suggest` would;
//  4. none: the value stays a placeholder everywhere, and a request carrying
//     it is refused.

// Where a project value's binding came from, as scrim run prints it.
const (
	viaCatalogRef   = "catalog entry "
	viaCatalogValue = "same value as catalog entry "
)

// boundValue is a current store value bound to hosts by the catalog.
type boundValue struct {
	value []byte
	bd    catalog.Binding
}

// projectBinding is a project value's binding and how it was found.
type projectBinding struct {
	bd  catalog.Binding
	via string
	// shape is set when the entry asks for format-preserving placeholders.
	shape bool
}

// bindProject resolves pv's binding against the catalog and the bound store
// values. It copies no value.
func bindProject(cat *catalog.Catalog, bound []boundValue, pv projectValue) projectBinding {
	bd := catalog.Binding{Name: pv.ref.String(), Ref: pv.ref, Class: catalog.ClassCredential, Selected: "reference"}
	if cat != nil {
		if c := cat.Ref(pv.ref); c.Injectable() && projectEntryNames(cat, c.Name, pv) {
			return projectBinding{bd: c, via: viaCatalogRef + c.Name, shape: c.Class != catalog.ClassDisplay}
		}
	}
	var same *boundValue
	_ = pv.v.Expose(func(v []byte) error {
		for i := range bound {
			if subtle.ConstantTimeCompare(bound[i].value, v) == 1 {
				same = &bound[i]
				return nil
			}
		}
		return nil
	})
	if same != nil {
		c := same.bd
		c.Ref = pv.ref
		return projectBinding{bd: c, via: viaCatalogValue + c.Name,
			shape: c.PlaceholderFormat == placeholder.FormatShape && c.Class != catalog.ClassDisplay}
	}
	var hosts []string
	for _, h := range pv.hints {
		if catalog.ValidHost(h) && !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) > 0 {
		bd.Hosts = hosts
		return projectBinding{bd: bd, via: pv.via, shape: true}
	}
	return projectBinding{bd: bd, shape: true}
}

// projectEntryNames reports whether the catalog entry name binds pv: its
// reference is pv's own or names the whole file. A file is not a secret
// with fields: the entry for one key of a .env file says nothing about the
// file's other keys.
func projectEntryNames(cat *catalog.Catalog, name string, pv projectValue) bool {
	e, err := cat.Name(name)
	if err != nil {
		return false
	}
	return e.Ref == pv.ref || e.Ref.Field == "" && e.Ref.Secret() == pv.ref.Secret()
}

// projectEntries copies the project values into snapshot entries, each with
// its binding. bound are the entries already built with their bindings.
func (b *SnapshotBuilder) projectEntries(p *projectValues, cat *catalog.Catalog, bound []boundValue, keys map[string]bool,
	declared map[string]bool) []*pb.ValueEntry {
	var out []*pb.ValueEntry
	p.eachProject(func(pv projectValue) {
		e := &pb.ValueEntry{Store: projectValueStore, Class: pb.ValueClass_VALUE_CLASS_CREDENTIAL, Ref: pv.ref.String(),
			Labels: b.labels(keys, pv.ref, nil)}
		if err := pv.v.Expose(func(raw []byte) error { e.Value = slices.Clone(raw); return nil }); err != nil || len(e.Value) == 0 {
			clear(e.Value)
			return
		}
		pbd := bindProject(cat, bound, pv)
		bd := pbd.bd
		e.Slug = SlugFor(namedBinding(bd), pv.ref)
		if bd.Name != pv.ref.String() {
			e.Name = bd.Name
		}
		if bd.Class == catalog.ClassDisplay {
			e.Class = pb.ValueClass_VALUE_CLASS_DISPLAY
		}
		e.BoundHosts = slices.Clone(bd.Hosts)
		e.InjectLocations = slices.Clone(bd.Inject)
		bindExtras(e, cat, bd)
		if pbd.shape {
			e.PlaceholderFormat = placeholder.FormatShape
		}
		if bd.Placeholder != "" && !declared[bd.Placeholder] {
			declared[bd.Placeholder] = true
			e.DeclaredPlaceholders = []string{bd.Placeholder}
		}
		out = append(out, e)
	})
	return out
}

// namedBinding is bd as SlugFor reads it: a binding without a catalog name
// gives the reference's slug.
func namedBinding(bd catalog.Binding) catalog.Binding {
	if bd.Name == bd.Ref.String() {
		bd.Name = ""
	}
	return bd
}

// boundFrom lists the entries bound to hosts, with their catalog bindings,
// for bindProject. The values are the entries' own bytes, not copies.
func boundFrom(entries []*pb.ValueEntry, bindings []catalog.Binding) []boundValue {
	var out []boundValue
	for i, e := range entries {
		if len(e.GetBoundHosts()) == 0 || e.GetClass() == pb.ValueClass_VALUE_CLASS_DISPLAY || i >= len(bindings) {
			continue
		}
		out = append(out, boundValue{value: e.GetValue(), bd: bindings[i]})
	}
	return out
}

// ProjectReport says, for each of a session's project values in order, the
// placeholders the agent's copy of the file may show and the hosts the value
// is injected toward. It runs with the project values locked and reads the
// other sources' current values to find a catalog credential with the same
// value; the copies it makes are wiped before it returns.
func (b *SnapshotBuilder) projectReport(values []projectValue) []localapi.RegisteredValue {
	var cat *catalog.Catalog
	if b.Catalog != nil {
		cat = b.Catalog()
	}
	var bound []boundValue
	defer func() {
		for _, bv := range bound {
			secret.WipeBytes(bv.value)
		}
	}()
	if cat != nil {
		for _, src := range b.Values {
			if _, ok := src.(*projectValues); ok {
				continue
			}
			src.EachValue(func(s refresh.Source, v secret.Value) {
				if s.Ref.IsZero() || s.Retained || s.Pending {
					return
				}
				bd := cat.Ref(s.Ref)
				if !bd.Injectable() || bd.Class == catalog.ClassDisplay {
					return
				}
				_ = v.Expose(func(raw []byte) error {
					bound = append(bound, boundValue{value: slices.Clone(raw), bd: bd})
					return nil
				})
			})
		}
	}
	b.mu.Lock()
	var key placeholder.Key
	ok := b.keys != nil && len(b.keys.Keys) > 0
	if ok {
		key = b.keys.Current()
	}
	b.mu.Unlock()
	out := make([]localapi.RegisteredValue, 0, len(values))
	for _, pv := range values {
		pbd := bindProject(cat, bound, pv)
		r := localapi.RegisteredValue{Name: pv.ref.Path + "#" + pv.ref.Field, Hosts: slices.Clone(pbd.bd.Hosts)}
		if len(r.Hosts) > 0 {
			r.Via = pbd.via
		}
		if pbd.bd.Placeholder != "" {
			r.Declared = pbd.bd.Placeholder
		}
		if ok {
			slug := SlugFor(namedBinding(pbd.bd), pv.ref)
			b.mu.Lock()
			if p, err := placeholder.Derive(key, slug, pv.v); err == nil {
				r.Placeholder = p
			}
			if pbd.shape {
				if p, err := placeholder.Shaped(key, slug, pv.v); err == nil {
					r.Shaped = p
				}
			}
			b.mu.Unlock()
		}
		out = append(out, r)
	}
	return out
}
