// SPDX-License-Identifier: AGPL-3.0-only

package selfupdate_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/heliopsy/scrim/internal/selfupdate"
)

// The v2.2.0 release's checksums.txt and its Sigstore bundle, as published,
// and the public-good trusted root at the time (fetched through TUF). They
// verify offline: the certificate is checked at the time Rekor recorded the
// signature, not now.
func realRelease(t *testing.T) (sums, bundleJSON []byte, verifier *selfupdate.Sigstore) {
	t.Helper()
	read := func(p string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", p))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	tr, err := root.NewTrustedRootFromJSON(read("trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	v := &selfupdate.Sigstore{TrustedMaterial: func(context.Context) (root.TrustedMaterial, error) { return tr, nil }}
	return read("v2.2.0/checksums.txt"), read("v2.2.0/checksums.txt.sigstore.json"), v
}

func TestRealReleaseSignatureVerifies(t *testing.T) {
	sums, b, v := realRelease(t)
	if err := v.VerifyChecksums(context.Background(), sums, b); err != nil {
		t.Fatalf("the published v2.2.0 signature did not verify: %v", err)
	}
}

func TestTamperedChecksumsAreRefused(t *testing.T) {
	sums, b, v := realRelease(t)
	// One hex digit of the first sum changed: what an attacker who swapped
	// an archive and edited its line would serve.
	tampered := bytes.Clone(sums)
	if tampered[0] == '0' {
		tampered[0] = '1'
	} else {
		tampered[0] = '0'
	}
	if err := v.VerifyChecksums(context.Background(), tampered, b); err == nil {
		t.Fatal("a tampered checksums.txt verified")
	}
	if err := v.VerifyChecksums(context.Background(), append(bytes.Clone(sums), "deadbeef  scrim_9.9.9_linux_amd64.tar.gz\n"...), b); err == nil {
		t.Fatal("a checksums.txt with an added line verified")
	}
}

func TestWrongIdentityIsRefused(t *testing.T) {
	sums, b, v := realRelease(t)
	for _, tc := range []struct{ name, identity, issuer string }{
		{"another repository", `^https://github\.com/Heliopsy/tix/\.github/workflows/release\.yaml@refs/heads/main$`, ""},
		{"another workflow", `^https://github\.com/Heliopsy/scrim/\.github/workflows/ci\.yaml@refs/heads/main$`, ""},
		{"a tag only", `^https://github\.com/Heliopsy/scrim/\.github/workflows/release\.yaml@refs/tags/v.*$`, ""},
		{"another issuer", "", "https://accounts.google.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := *v
			w.Identity, w.Issuer = tc.identity, tc.issuer
			if err := w.VerifyChecksums(context.Background(), sums, b); err == nil {
				t.Fatal("verified against the wrong signer")
			}
		})
	}
}

func TestGarbageBundleIsRefused(t *testing.T) {
	sums, b, v := realRelease(t)
	for name, bad := range map[string][]byte{
		"empty":     nil,
		"not json":  []byte("not a bundle"),
		"truncated": b[:len(b)/2],
		"no tlog":   []byte(strings.Replace(string(b), `"tlogEntries"`, `"tlogEntriesX"`, 1)),
	} {
		t.Run(name, func(t *testing.T) {
			if err := v.VerifyChecksums(context.Background(), sums, bad); err == nil {
				t.Fatal("a broken bundle verified")
			}
		})
	}
}

// virtual is a Sigstore of the test's own: a Fulcio CA, a Rekor log and a
// TSA whose keys exist only in this process.
type virtual struct {
	vs *ca.VirtualSigstore
}

func newVirtual(t *testing.T) *virtual {
	t.Helper()
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	return &virtual{vs: vs}
}

// verifier trusts only the virtual Sigstore. It issues no SCTs, so the
// SCT requirement of the production options is left out; the real release
// fixture above covers it.
func (v *virtual) verifier() *selfupdate.Sigstore {
	return &selfupdate.Sigstore{
		TrustedMaterial: func(context.Context) (root.TrustedMaterial, error) { return v.vs, nil },
		Options:         []verify.VerifierOption{verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1)},
	}
}

// sign returns a Sigstore bundle (v0.1 JSON, the inclusion promise form)
// signing artifact as identity.
func (v *virtual) sign(t *testing.T, identity, issuer string, artifact []byte) []byte {
	t.Helper()
	e, err := v.vs.Sign(identity, issuer, artifact)
	if err != nil {
		t.Fatal(err)
	}
	vc, err := e.VerificationContent()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := e.SignatureContent()
	if err != nil {
		t.Fatal(err)
	}
	ms := sc.MessageSignatureContent()
	entries, err := e.TlogEntries()
	if err != nil || len(entries) != 1 {
		t.Fatalf("tlog entries: %v", err)
	}
	tle := entries[0].TransparencyLogEntry()
	set, err := v.vs.RekorSignPayload(tlog.RekorPayload{
		Body:           base64.StdEncoding.EncodeToString(tle.CanonicalizedBody),
		IntegratedTime: tle.IntegratedTime,
		LogIndex:       tle.LogIndex,
		LogID:          hex.EncodeToString(tle.LogId.KeyId),
	})
	if err != nil {
		t.Fatal(err)
	}
	tle.KindVersion = &protorekor.KindVersion{Kind: "hashedrekord", Version: "0.0.1"}
	tle.InclusionPromise = &protorekor.InclusionPromise{SignedEntryTimestamp: set}
	ts, err := e.Timestamps()
	if err != nil {
		t.Fatal(err)
	}
	var rfc []*protocommon.RFC3161SignedTimestamp
	for _, b := range ts {
		rfc = append(rfc, &protocommon.RFC3161SignedTimestamp{SignedTimestamp: b})
	}
	pb := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_X509CertificateChain{X509CertificateChain: &protocommon.X509CertificateChain{
				Certificates: []*protocommon.X509Certificate{{RawBytes: vc.(*bundle.Certificate).Certificate().Raw}},
			}},
			TlogEntries:               []*protorekor.TransparencyLogEntry{tle},
			TimestampVerificationData: &protobundle.TimestampVerificationData{Rfc3161Timestamps: rfc},
		},
		Content: &protobundle.Bundle_MessageSignature{MessageSignature: &protocommon.MessageSignature{
			MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: ms.Digest()},
			Signature:     ms.Signature(),
		}},
	}
	b, err := bundle.NewBundle(pb)
	if err != nil {
		t.Fatal(err)
	}
	out, err := b.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const (
	mainIdentity = "https://github.com/Heliopsy/scrim/.github/workflows/release.yaml@refs/heads/main"
	tagIdentity  = "https://github.com/Heliopsy/scrim/.github/workflows/release.yaml@refs/tags/v2.3.0-rc.1"
)

func TestVirtualSignatureByTheReleaseWorkflowVerifies(t *testing.T) {
	v := newVirtual(t)
	sums := []byte("abc  scrim_1.0.0_linux_amd64.tar.gz\n")
	for _, id := range []string{mainIdentity, tagIdentity} {
		if err := v.verifier().VerifyChecksums(context.Background(), sums, v.sign(t, id, selfupdate.ReleaseIssuer, sums)); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
}

func TestVirtualSignatureByAnotherSignerIsRefused(t *testing.T) {
	v := newVirtual(t)
	sums := []byte("abc  scrim_1.0.0_linux_amd64.tar.gz\n")
	for _, tc := range []struct{ name, identity, issuer string }{
		{"a fork", "https://github.com/evil/scrim/.github/workflows/release.yaml@refs/heads/main", selfupdate.ReleaseIssuer},
		{"a branch", "https://github.com/Heliopsy/scrim/.github/workflows/release.yaml@refs/heads/feature", selfupdate.ReleaseIssuer},
		{"another workflow", "https://github.com/Heliopsy/scrim/.github/workflows/ci.yaml@refs/heads/main", selfupdate.ReleaseIssuer},
		{"a suffix", mainIdentity + "x", selfupdate.ReleaseIssuer},
		{"an e-mail", "maintainer@example.com", "https://accounts.google.com"},
		{"another issuer", mainIdentity, "https://token.actions.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := v.verifier().VerifyChecksums(context.Background(), sums, v.sign(t, tc.identity, tc.issuer, sums)); err == nil {
				t.Fatal("verified a signature by the wrong signer")
			}
		})
	}
}

func TestVirtualSignatureFromAnotherSigstoreIsRefused(t *testing.T) {
	trusted, other := newVirtual(t), newVirtual(t)
	sums := []byte("abc  scrim_1.0.0_linux_amd64.tar.gz\n")
	if err := trusted.verifier().VerifyChecksums(context.Background(), sums, other.sign(t, mainIdentity, selfupdate.ReleaseIssuer, sums)); err == nil {
		t.Fatal("verified a signature from an untrusted Sigstore")
	}
}
