// SPDX-License-Identifier: AGPL-3.0-only

package sshkeys

import (
	"context"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/gate"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/sshagent"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/stores"
)

const userRules = `default: deny
rules:
  - name: own-keys
    decision: allow
    when: op == "ssh.sign" && ssh.source == "user" && agent.kind == "session"
  - name: not-prod
    decision: deny
    when: op == "ssh.sign" && ssh.user == "root"
`

// TestUserKeysOfferedAndChecked: the user keys a session's launcher holds
// are offered and allowed by the rules on ssh.source, every decision is
// audited with the fingerprint and the session and without the data, the
// gate looks up no store labels for them, and callers that are not a
// session are refused.
func TestUserKeysOfferedAndChecked(t *testing.T) {
	r := newRig(t, userRules, map[string][]byte{})
	r.k.Gate.(*gate.Gate).Labels = func(_ context.Context, ref stores.Ref) (map[string]string, error) {
		t.Errorf("labels looked up for %s", ref)
		return nil, nil
	}
	ctx := context.Background()
	own := signer(t, ed25519Key(t))
	blob := own.PublicKey().Marshal()
	sess := []byte("session-identifier-0123456789")
	bind := []sshagent.Binding{r.bind(t, sess)}

	keys, err := r.k.UserKeys(ctx, dev, bind, []sshagent.Key{
		{Blob: blob, Comment: "~/.ssh/id_test"},
		{Blob: []byte("not a key"), Comment: "~/.ssh/broken"},
		{Blob: blob, Comment: "bad\nname"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Comment != "~/.ssh/id_test" {
		t.Fatalf("offered %+v", keys)
	}

	data := login(sess, "git", own.PublicKey(), r.host.PublicKey())
	if err := r.k.CheckUser(ctx, dev, "~/.ssh/id_test", sshagent.SignRequest{Key: blob, Data: data, Bindings: bind}); err != nil {
		t.Fatalf("allowed signature refused: %v", err)
	}
	root := login(sess, "root", own.PublicKey(), r.host.PublicKey())
	if err := r.k.CheckUser(ctx, dev, "~/.ssh/id_test", sshagent.SignRequest{Key: blob, Data: root, Bindings: bind}); err == nil {
		t.Fatal("a deny rule did not stop a user key")
	}
	if err := r.k.CheckUser(ctx, dev, "~/.ssh/id_test", sshagent.SignRequest{Key: blob, Data: []byte("sign me")}); err == nil {
		t.Fatal("arbitrary data was allowed for a user key")
	}

	peer := identity.Identity{Agent: "peer:1000", Source: identity.SourcePeer, Scopes: identity.AgentScopes, Peer: identity.Peer{UID: 1000}}
	if _, err := r.k.UserKeys(ctx, peer, bind, []sshagent.Key{{Blob: blob, Comment: "x"}}); err == nil {
		t.Fatal("a caller that is not a session listed user keys")
	}
	if err := r.k.CheckUser(ctx, peer, "x", sshagent.SignRequest{Key: blob, Data: data, Bindings: bind}); err == nil {
		t.Fatal("a caller that is not a session got a user-key decision")
	}

	var allowed, denied, refused int
	for _, e := range r.audit(t) {
		if e.Action != gate.ActionDecision {
			continue
		}
		switch {
		case e.Rule == RuleRefused:
			refused++
		case e.Effect == policy.Allow:
			allowed++
			if e.Attrs["ssh_key"] != ssh.FingerprintSHA256(own.PublicKey()) || e.Attrs["ssh_source"] != policy.SSHSourceUser ||
				e.Agent.Session != "s1" || e.Ref != UserKeyRef(blob) || e.Rule != "own-keys" {
				t.Errorf("allowed entry: %+v", e)
			}
		default:
			denied++
		}
		if strings.Contains(e.Reason, string(data)) {
			t.Error("the signed data is in the audit log")
		}
	}
	if allowed != 1 || denied != 1 || refused != 1 {
		t.Fatalf("audit: %d allowed, %d denied, %d refused; want 1, 1, 1", allowed, denied, refused)
	}

	if err := r.bg.Engage(ctx, "test", "test"); err != nil {
		t.Fatal(err)
	}
	if keys, _ := r.k.UserKeys(ctx, dev, bind, []sshagent.Key{{Blob: blob, Comment: "x"}}); len(keys) != 0 {
		t.Fatal("break-glass must hide the user's keys too")
	}
}

// TestUserKeyGrantWindow: an ask rule on a user key leaves a grant for that
// key, so the next signature goes through without asking; another key
// asks again.
func TestUserKeyGrantWindow(t *testing.T) {
	r := newRig(t, `default: deny
rules:
  - name: ask-own
    decision: ask
    when: op == "ssh.sign" && ssh.source == "user"
    grant: {ttl: 10m}
`, map[string][]byte{})
	ctx := context.Background()
	go func() {
		for ctx.Err() == nil {
			pending, _ := r.apps.List(ctx, state.ApprovalFilter{Status: state.ApprovalPending})
			for _, a := range pending {
				_, _ = r.apps.Decide(ctx, a.ID, approval.Decision{Approve: true, By: "test", Via: "api"})
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	check := func(s ssh.Signer) error {
		sess := []byte("session-" + time.Now().Format(time.RFC3339Nano))
		return r.k.CheckUser(ctx, dev, "~/.ssh/id_test", sshagent.SignRequest{Key: s.PublicKey().Marshal(),
			Data: login(sess, "git", s.PublicKey(), r.host.PublicKey()), Bindings: []sshagent.Binding{r.bind(t, sess)}})
	}
	count := func() int {
		all, _ := r.apps.List(ctx, state.ApprovalFilter{})
		return len(all)
	}
	a, b := signer(t, ed25519Key(t)), signer(t, ed25519Key(t))
	for i, s := range []ssh.Signer{a, a, b} {
		if err := check(s); err != nil {
			t.Fatalf("signature %d: %v", i, err)
		}
	}
	if n := count(); n != 2 {
		t.Fatalf("%d approvals; want 2 (the grant covers the second signature with the first key)", n)
	}
}
