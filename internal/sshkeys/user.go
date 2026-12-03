// SPDX-License-Identifier: AGPL-3.0-only

package sshkeys

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/sshagent"
	"github.com/heliopsy/scrim/internal/stores"
)

// The user's own keys (specs/credential-injection, "Session ssh-agent
// serves the user's own keys"): `scrim run` signs with them outside the
// session, from the private key files its filesystem view hides or through
// the user's own ssh-agent. The control plane never sees them. It decides
// each list and signature through the same gate as a catalog key, as
// ssh.source "user", and audits it; the launcher signs only after an
// allow.

// UserKeyScheme is the reference scheme of a user key in policy requests,
// grants and audit entries (`user-ssh://<sha256 of the public key>`). No
// store has it.
const UserKeyScheme = "user-ssh"

// maxUserKeyName bounds the name the launcher gives a user key.
const maxUserKeyName = 256

// UserKeyRef is the reference of the user key whose public key, in wire
// format, is blob: its SHA-256, base64url.
func UserKeyRef(blob []byte) stores.Ref {
	sum := sha256.Sum256(blob)
	return stores.Ref{Scheme: UserKeyScheme, Path: base64.RawURLEncoding.EncodeToString(sum[:])}
}

// authorizeUser lets only a `scrim run` session ask about user keys: the
// keys are its launcher's, and no other caller has a launcher that holds
// them.
func authorizeUser(id identity.Identity) error {
	if err := authorize(id); err != nil {
		return err
	}
	if id.Source != identity.SourceSession {
		return agenttools.Errorf(agenttools.CodeForbidden, "only a scrim run session signs with the user's own ssh keys")
	}
	return nil
}

func validUserKeyName(name string) bool {
	if name == "" || len(name) > maxUserKeyName || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func (k *Keyring) userRequest(id identity.Identity, blob []byte, name string) policy.Request {
	return policy.Request{
		Agent: id.PolicyAgent(), Action: policy.ActionSign, Ref: UserKeyRef(blob), Name: name, Store: UserKeyScheme,
		Tool: Tool, Time: k.now(),
	}
}

// UserKeys returns the user keys, of those a session's launcher holds, that
// policy could let the session sign with on a connection with these
// bindings. Each key's Comment is its name (`~/.ssh/id_ed25519`,
// `agent:<comment>`); malformed keys and names are left out.
func (k *Keyring) UserKeys(ctx context.Context, id identity.Identity, bindings []sshagent.Binding, keys []sshagent.Key) ([]sshagent.Key, error) {
	if err := authorizeUser(id); err != nil {
		return nil, err
	}
	host, err := sshagent.HostOf(bindings)
	if err != nil {
		return nil, agenttools.Errorf(agenttools.CodeDenied, "%s", err.Error())
	}
	out := []sshagent.Key{}
	if k.DenyAll != nil && k.DenyAll() {
		return out, nil
	}
	hostName, hostFP := k.hostOf(host)
	for _, key := range keys {
		pub, err := ssh.ParsePublicKey(key.Blob)
		if err != nil || !validUserKeyName(key.Comment) {
			continue
		}
		req := k.userRequest(id, key.Blob, key.Comment)
		req.Host = hostName
		req.SSH = policy.SSHRequest{Kind: policy.SSHKindList, Key: ssh.FingerprintSHA256(pub), HostKey: hostFP,
			Source: policy.SSHSourceUser}
		if k.Offer.MayAllow(req, unknownAtList...) {
			out = append(out, key)
		}
	}
	return out, nil
}

// CheckUser decides a signature with the user key name, whose public key is
// req.Key: the data is parsed and checked against the bindings as for a
// catalog key, then policy decides (asking a human if a rule says so) and
// the gate audits it. A nil error means the launcher may sign.
func (k *Keyring) CheckUser(ctx context.Context, id identity.Identity, name string, req sshagent.SignRequest) error {
	if err := authorizeUser(id); err != nil {
		return err
	}
	sc, err := k.parse(ctx, id, req)
	if err != nil {
		return err
	}
	pub, err := ssh.ParsePublicKey(req.Key)
	if err != nil {
		return sc.refuse(ctx, k, id, "malformed key")
	}
	if !validUserKeyName(name) {
		return sc.refuse(ctx, k, id, "invalid user key name")
	}
	sc.attrs["ssh_source"] = policy.SSHSourceUser
	return k.decide(ctx, sc, k.userRequest(id, req.Key, name), ssh.FingerprintSHA256(pub), policy.SSHSourceUser)
}
