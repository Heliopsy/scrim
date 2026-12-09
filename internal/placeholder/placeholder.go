// SPDX-License-Identifier: AGPL-3.0-only

// Package placeholder derives the placeholders the model sees in place of
// secret values (specs/redaction "Placeholder format", "Placeholder fields",
// design D3), and holds the versioned placeholder keys.
//
// A placeholder is `⟦scrim:<slug>:<vv><tag>⟧`: the slug names the reference,
// vv is the key version in two hex digits and tag is the first 8 bytes of
// HMAC-SHA256(key, "scrim-placeholder-v1" || 0x00 || value) in hex. The data
// plane computes the same function (scrim-redact `placeholder_for`); the
// control plane needs it for the placeholders it hands out itself (a captured
// token, a written secret) before the next snapshot reaches the data plane.
package placeholder

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/heliopsy/scrim/internal/secret"
)

// Placeholder delimiters.
const (
	Open  = "⟦scrim:"
	Close = "⟧"
)

// MaxSlugLen is the longest slug.
const MaxSlugLen = 48

// MinKeyLen is the shortest accepted key, as in the data plane.
const MinKeyLen = 16

const domain = "scrim-placeholder-v1\x00"

const tagBytes = 8

// Errors.
var (
	ErrKeyVersion = errors.New("placeholder: key version must be 1 to 255")
	ErrKeyShort   = fmt.Errorf("placeholder: key shorter than %d bytes", MinKeyLen)
	ErrSlug       = errors.New("placeholder: invalid slug")
)

// Key is one version of the placeholder key.
type Key struct {
	Version int
	Key     secret.Value
}

// Validate checks the version and length, never the bytes.
func (k Key) Validate() error {
	if k.Version < 1 || k.Version > 255 {
		return ErrKeyVersion
	}
	if k.Key.Len() < MinKeyLen {
		return ErrKeyShort
	}
	return nil
}

// ValidSlug reports whether s is a slug: [a-z0-9-], 1 to 48 bytes, not
// starting or ending with '-'.
func ValidSlug(s string) bool {
	if s == "" || len(s) > MaxSlugLen || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		if !isSlugByte(s[i]) {
			return false
		}
	}
	return true
}

func isSlugByte(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' }

// Slug derives a slug from any alias exactly like the data plane
// (scrim-redact `RefSlug::from_alias`): ASCII letters are lower-cased, every
// run of other characters becomes one '-', the result is trimmed and cut to
// 48 bytes, and an alias with no usable character becomes "ref".
func Slug(alias string) string {
	var b strings.Builder
	dash := false
	for i := range len(alias) {
		c := alias[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteByte(c)
		} else {
			dash = true
		}
		if b.Len() >= MaxSlugLen {
			break
		}
	}
	out := b.String()
	if len(out) > MaxSlugLen {
		out = out[:MaxSlugLen]
	}
	out = strings.TrimRight(out, "-")
	if out == "" {
		return "ref"
	}
	return out
}

// Derive returns the placeholder for value under slug with k.
func Derive(k Key, slug string, value secret.Value) (string, error) {
	if err := k.Validate(); err != nil {
		return "", err
	}
	if !ValidSlug(slug) {
		return "", ErrSlug
	}
	var tag []byte
	err := k.Key.Expose(func(key []byte) error {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(domain))
		return value.Expose(func(v []byte) error {
			m.Write(v)
			tag = m.Sum(nil)[:tagBytes]
			return nil
		})
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s%s:%02x%s%s", Open, slug, k.Version, hex.EncodeToString(tag), Close), nil
}

// Case is the ASCII case a placeholder's value resolves to: its case suffix
// (specs/redaction "Case suffix"), `.u` (every letter upper case), `.l`
// (every letter lower case) or `.<hex>`, 1 to 16 lowercase hex digits, the
// last not 0, naming the letters flipped from the stored value: letter i
// (counting the value's ASCII letters from 0) is bit i%4 of digit i/4. The
// data plane writes it when it replaced another case of a value than the one
// stored (scrim-redact `Case`).
type Case struct {
	kind byte // 0 none, 'u', 'l' or 'f'
	flip uint64
}

// SplitCase splits a bracket placeholder into the placeholder without its
// case suffix and the case. ok is false when the suffix is malformed.
func SplitCase(ph string) (base string, c Case, ok bool) {
	body, found := strings.CutSuffix(ph, Close)
	if !found {
		return ph, Case{}, true
	}
	dot := strings.LastIndexByte(body, '.')
	if dot < 0 {
		return ph, Case{}, true
	}
	suffix := body[dot+1:]
	base = body[:dot] + Close
	switch suffix {
	case "u", "l":
		return base, Case{kind: suffix[0]}, true
	}
	if suffix == "" || len(suffix) > 16 || suffix[len(suffix)-1] == '0' {
		return ph, Case{}, false
	}
	var m uint64
	for i := range len(suffix) {
		c := suffix[i]
		var v byte
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		default:
			return ph, Case{}, false
		}
		m |= uint64(v) << (4 * i)
	}
	return base, Case{kind: 'f', flip: m}, true
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// Apply writes v in case c into a new slice the caller wipes. ok is false
// when the case does not fit v: a suffix needs letters, and a flip may name
// only letters v has.
func (c Case) Apply(v []byte) (out []byte, ok bool) {
	n := 0
	for _, b := range v {
		if isLetter(b) {
			n++
		}
	}
	switch c.kind {
	case 'u', 'l':
		if n == 0 {
			return nil, false
		}
	case 'f':
		if c.flip == 0 || n < 64 && c.flip>>uint(n) != 0 {
			return nil, false
		}
	}
	out = make([]byte, len(v))
	copy(out, v)
	i := 0
	for k, b := range out {
		if !isLetter(b) {
			continue
		}
		switch c.kind {
		case 'u':
			out[k] = b &^ 0x20
		case 'l':
			out[k] = b | 0x20
		case 'f':
			if i < 64 && c.flip>>uint(i)&1 == 1 {
				out[k] = b ^ 0x20
			}
		}
		i++
	}
	return out, true
}
