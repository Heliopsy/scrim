// SPDX-License-Identifier: AGPL-3.0-only

package app_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/app"
	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/stores"
)

// TestDaemonStartExpiresLeftoverApprovalsOnSQLite covers "Pending approvals
// do not outlive a single-process restart" through the path the daemon
// takes: an approval left pending by the previous process is expired once
// RunPolicy starts, and one created by the new process stays pending.
func TestDaemonStartExpiresLeftoverApprovalsOnSQLite(t *testing.T) {
	opts := isolated(t, "SCRIM_STATE_BACKEND=sqlite", "SCRIM_APPROVALS_TIMEOUT=10m")
	req := approval.Request{
		Policy: policy.Request{Agent: policy.Agent{ID: "agent-a", Kind: policy.IdentitySession},
			Action: policy.ActionInject, Ref: stores.MustParseRef("bao://kv/agents/github"), Host: "api.github.com", Method: "POST"},
		Decision: policy.Decision{Effect: policy.Ask, Rule: "github-write", Reason: "writes need a human"},
	}
	create := func(a *app.App) *state.Approval {
		t.Helper()
		ap, err := a.PolicyParts.Approvals.Create(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		return ap
	}

	first, err := app.New(t.Context(), opts, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	left := create(first)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := app.New(t.Context(), opts, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	fresh := create(second)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { second.RunPolicy(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := second.PolicyParts.Approvals.Get(t.Context(), left.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		if got.Status == state.ApprovalExpired {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("approval left by the previous process is still %s after the daemon started", got.Status)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got, _ := second.PolicyParts.Approvals.Get(t.Context(), fresh.ID, ""); got.Status != state.ApprovalPending {
		t.Fatalf("approval created by the running daemon = %s, want pending", got.Status)
	}
}
