// SPDX-License-Identifier: AGPL-3.0-only

package sops

// Creation rules: the encryption rule of a file scrim creates comes from
// the `.sops.yaml` sops itself would use, found the way sops finds it (the
// nearest `.sops.yaml` in the file's directory or a parent) and matched the
// way sops matches it (the first creation rule whose path_regex matches the
// file's path relative to the config's directory, or that has none).
//
// The recipients do not come from it: a `.sops.yaml` next to the store's
// files may be writable by the sessions scrim keeps secrets from. A new
// file is encrypted to the store's configured recipients, and a rule that
// names any other key is refused (write.go).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"
)

// sopsConfigName is the only name sops looks for (it ignores .sops.yml).
const sopsConfigName = ".sops.yaml"

// maxConfigDepth bounds the upward search, as sops does.
const maxConfigDepth = 100

// errNoRule: no creation rule gives recipients for a new file.
type errNoRule struct{ what string }

func (e errNoRule) Error() string { return e.what }

// encRule is the encryption rule of a new file: at most one of sops' rule
// keys and its value, and mac_only_encrypted.
type encRule struct {
	name, value string
	macOnly     bool
}

// creationRule is the part of a sops creation rule scrim understands.
type creationRule struct {
	PathRegex               string     `yaml:"path_regex"`
	Age                     any        `yaml:"age"`
	PGP                     any        `yaml:"pgp"`
	KMS                     any        `yaml:"kms"`
	GCPKMS                  any        `yaml:"gcp_kms"`
	HCKms                   any        `yaml:"hckms"`
	AzureKeyVault           any        `yaml:"azure_keyvault"`
	VaultURI                any        `yaml:"hc_vault_transit_uri"`
	KeyGroups               []keyGroup `yaml:"key_groups"`
	ShamirThreshold         int        `yaml:"shamir_threshold"`
	UnencryptedSuffix       string     `yaml:"unencrypted_suffix"`
	EncryptedSuffix         string     `yaml:"encrypted_suffix"`
	UnencryptedRegex        string     `yaml:"unencrypted_regex"`
	EncryptedRegex          string     `yaml:"encrypted_regex"`
	UnencryptedCommentRegex string     `yaml:"unencrypted_comment_regex"`
	EncryptedCommentRegex   string     `yaml:"encrypted_comment_regex"`
	MACOnlyEncrypted        bool       `yaml:"mac_only_encrypted"`
}

type keyGroup struct {
	Age     []string `yaml:"age"`
	PGP     any      `yaml:"pgp"`
	KMS     any      `yaml:"kms"`
	GCPKMS  any      `yaml:"gcp_kms"`
	HCKms   any      `yaml:"hckms"`
	AzureKV any      `yaml:"azure_keyvault"`
	Vault   any      `yaml:"hc_vault"`
	Merge   any      `yaml:"merge"`
}

type sopsConfigFile struct {
	CreationRules []creationRule `yaml:"creation_rules"`
}

// keyList reads a key field written as a comma-separated string or a list,
// as sops' parseKeyField does.
func keyList(v any) ([]string, bool) {
	var out []string
	switch x := v.(type) {
	case nil:
	case string:
		for k := range strings.SplitSeq(x, ",") {
			if k = strings.TrimSpace(k); k != "" {
				out = append(out, k)
			}
		}
	case []any:
		for _, it := range x {
			s, ok := it.(string)
			if !ok {
				return nil, false
			}
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	default:
		return nil, false
	}
	return out, true
}

func present(v any) bool {
	l, ok := keyList(v)
	return !ok || len(l) > 0
}

// errOutside: a path would leave the store.
type errOutside struct{ what string }

func (e errOutside) Error() string { return e.what }

// findSopsConfigFrom looks for .sops.yaml in dir and its parents. dir is
// configuration (a listed file's directory, the root's parent), and rel is
// the file's slash-separated path relative to dir. It returns the content,
// the file's path relative to the config's directory and the config's path.
func findSopsConfigFrom(dir, rel string) (cfg []byte, frel, where string, err error) {
	for range maxConfigDepth {
		p := filepath.Join(dir, sopsConfigName)
		b, err := os.ReadFile(p)
		if err == nil {
			return b, rel, p, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, "", "", fmt.Errorf("reading %s: %w", p, err)
		}
		up := filepath.Dir(dir)
		if up == dir {
			break
		}
		rel = filepath.Base(dir) + "/" + rel
		dir = up
	}
	return nil, "", "", errNoRule{fmt.Sprintf("no %s in the file's directory or above it", sopsConfigName)}
}

// creationFor returns the age recipients and encryption rule sops would use
// to create the file at rel (relative to the config at where). errNoRule
// means no rule applies.
func creationFor(cfg []byte, rel, where string) ([]string, encRule, error) {
	var f sopsConfigFile
	if err := yaml.Unmarshal(cfg, &f); err != nil {
		return nil, encRule{}, fmt.Errorf("%s does not parse as a sops configuration", where)
	}
	if len(f.CreationRules) == 0 {
		return nil, encRule{}, errNoRule{fmt.Sprintf("%s has no creation_rules", where)}
	}
	var rule *creationRule
	for i := range f.CreationRules {
		r := &f.CreationRules[i]
		if r.PathRegex == "" {
			rule = r
			break
		}
		re, err := regexp.Compile(r.PathRegex)
		if err != nil {
			return nil, encRule{}, fmt.Errorf("%s: creation rule %d has a path_regex that does not compile", where, i)
		}
		if re.MatchString(rel) {
			rule = r
			break
		}
	}
	if rule == nil {
		return nil, encRule{}, errNoRule{fmt.Sprintf("no creation rule in %s matches %s", where, rel)}
	}
	only := errUnsupported{fmt.Sprintf("the creation rule in %s for %s names keys other than age recipients; scrim encrypts only to age X25519 recipients, so create the file with sops", where, rel)}
	var recipients []string
	switch {
	case len(rule.KeyGroups) > 1:
		return nil, encRule{}, errUnsupported{fmt.Sprintf("the creation rule in %s for %s has several key groups (Shamir secret sharing), which scrim does not write", where, rel)}
	case len(rule.KeyGroups) == 1:
		g := rule.KeyGroups[0]
		if present(g.PGP) || present(g.KMS) || present(g.GCPKMS) || present(g.HCKms) || present(g.AzureKV) || present(g.Vault) || g.Merge != nil {
			return nil, encRule{}, only
		}
		for _, a := range g.Age {
			if a = strings.TrimSpace(a); a != "" {
				recipients = append(recipients, a)
			}
		}
	default:
		if present(rule.PGP) || present(rule.KMS) || present(rule.GCPKMS) || present(rule.HCKms) || present(rule.AzureKeyVault) || present(rule.VaultURI) {
			return nil, encRule{}, only
		}
		var ok bool
		if recipients, ok = keyList(rule.Age); !ok {
			return nil, encRule{}, fmt.Errorf("%s: the age key of the creation rule for %s is neither a string nor a list of strings", where, rel)
		}
	}
	if rule.UnencryptedCommentRegex != "" || rule.EncryptedCommentRegex != "" {
		return nil, encRule{}, errUnsupported{"encrypted_comment_regex and unencrypted_comment_regex are not supported"}
	}
	var er encRule
	n := 0
	for _, c := range []struct{ name, value string }{
		{"unencrypted_suffix", rule.UnencryptedSuffix}, {"encrypted_suffix", rule.EncryptedSuffix},
		{"unencrypted_regex", rule.UnencryptedRegex}, {"encrypted_regex", rule.EncryptedRegex},
	} {
		if c.value != "" {
			er.name, er.value = c.name, c.value
			n++
		}
	}
	if n > 1 {
		return nil, encRule{}, fmt.Errorf("%s: the creation rule for %s names more than one encryption rule", where, rel)
	}
	if n == 0 {
		er.name, er.value = "unencrypted_suffix", defaultUnencryptedSuffix
	}
	er.macOnly = rule.MACOnlyEncrypted
	return recipients, er, nil
}
