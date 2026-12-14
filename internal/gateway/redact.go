// SPDX-License-Identifier: AGPL-3.0-only

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/secret"
)

// Redactor runs text through the data plane's redactor and guard, as
// POST /v1/redact does (daemon.redact). It owns text and wipes it. An error
// means the text is withheld.
type Redactor func(ctx context.Context, text []byte) (localapi.Redacted, error)

// parallel bounds the redactor calls one guardrail request makes at once.
const parallel = 4

// result is what one guardrail request's redaction found, for the answer
// and the audit log. It holds no value.
type result struct {
	Replacements int
	Refs         []string
}

func (r *result) add(o localapi.Redacted) {
	r.merge(result{Replacements: o.Replacements, Refs: o.Refs})
}

func (r *result) merge(o result) {
	r.Replacements += o.Replacements
	for _, ref := range o.Refs {
		if !slices.Contains(r.Refs, ref) {
			r.Refs = append(r.Refs, ref)
		}
	}
}

// errTooLarge is a text above the redactor's limit: the request is
// blocked, never passed through.
var errTooLarge = errors.New("a text is larger than the redactor accepts")

// core redacts the strings of a guardrail request: every string is sent on
// its own, so a value is matched as the model would see it (JSON escapes
// decoded) and the answer keeps the request's shape. Identical strings are
// redacted once. Any failure fails the whole request.
type core struct {
	redact Redactor
}

// strings redacts each string of in and returns them in order.
func (c core) strings(ctx context.Context, in []string) ([]string, result, error) {
	var res result
	uniq := map[string]int{}
	var todo []string
	for _, s := range in {
		if s == "" {
			continue
		}
		if len(s) > localapi.MaxRedactSize {
			return nil, res, errTooLarge
		}
		if _, ok := uniq[s]; !ok {
			uniq[s] = len(todo)
			todo = append(todo, s)
		}
	}
	outs := make([]localapi.Redacted, len(todo))
	errs := make([]error, len(todo))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallel)
	for i, s := range todo {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			errs[i] = ctx.Err()
			continue
		}
		wg.Go(func() {
			defer func() { <-sem }()
			// The redactor wipes what it is given: a copy.
			out, err := c.redact(ctx, []byte(s))
			if err != nil {
				errs[i] = err
				cancel()
				return
			}
			outs[i] = out
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, res, err
	}
	redacted := make([]string, len(todo))
	for i, o := range outs {
		res.add(o)
		redacted[i] = string(o.Text)
	}
	out := make([]string, len(in))
	for i, s := range in {
		if s == "" {
			continue
		}
		out[i] = redacted[uniq[s]]
	}
	return out, res, nil
}

// jsonValue redacts every string in a decoded JSON value, object keys
// included, and returns the redacted copy. Numbers stay json.Number, so
// they are written back as they came.
func (c core) jsonValue(ctx context.Context, v any) (any, result, error) {
	var strs []string
	collect(v, &strs)
	red, res, err := c.strings(ctx, strs)
	if err != nil {
		return nil, res, err
	}
	i := 0
	out, err := rebuild(v, red, &i)
	return out, res, err
}

func collect(v any, out *[]string) {
	switch t := v.(type) {
	case string:
		*out = append(*out, t)
	case []any:
		for _, x := range t {
			collect(x, out)
		}
	case map[string]any:
		for _, k := range sortedKeys(t) {
			*out = append(*out, k)
			collect(t[k], out)
		}
	}
}

func rebuild(v any, red []string, i *int) (any, error) {
	switch t := v.(type) {
	case string:
		s := red[*i]
		*i++
		return s, nil
	case []any:
		out := make([]any, len(t))
		for j, x := range t {
			y, err := rebuild(x, red, i)
			if err != nil {
				return nil, err
			}
			out[j] = y
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(t))
		for _, k := range sortedKeys(t) {
			nk := red[*i]
			*i++
			y, err := rebuild(t[k], red, i)
			if err != nil {
				return nil, err
			}
			if _, dup := out[nk]; dup {
				// Two keys redacted to one: the shape cannot be kept.
				return nil, errors.New("two object keys redact to the same placeholder")
			}
			out[nk] = y
		}
		return out, nil
	default:
		return v, nil
	}
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

// decodeJSON decodes raw into a generic value, numbers as json.Number, and
// wipes raw.
func decodeJSON(raw []byte, v any) error {
	defer secret.WipeBytes(raw)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("the body is not JSON: %w", err)
	}
	if d.More() {
		return errors.New("the body holds more than one JSON value")
	}
	return nil
}

// encodeJSON writes v without HTML escaping, so text the model sees is
// written back as it came.
func encodeJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
