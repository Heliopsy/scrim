// SPDX-License-Identifier: AGPL-3.0-only

package selfupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// The identity the release workflow signs with (docs/install.md): the
// workflow file of Heliopsy/scrim, run from main (release-please) or from a
// release tag, through GitHub Actions' OIDC issuer.
const (
	ReleaseIdentity = `^https://github\.com/Heliopsy/scrim/\.github/workflows/release\.yaml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)$`
	ReleaseIssuer   = "https://token.actions.githubusercontent.com"
)

// ChecksumVerifier checks the signature over a release's checksums.txt.
type ChecksumVerifier interface {
	VerifyChecksums(ctx context.Context, sums, bundleJSON []byte) error
}

// Sigstore verifies a keyless cosign signature (a Sigstore bundle) over
// checksums.txt, as `cosign verify-blob` does: the certificate chains to
// Fulcio, carries a CT log timestamp (SCT), the signature is in the Rekor
// transparency log and was made while the certificate was valid, and the
// certificate names the expected workflow and issuer.
type Sigstore struct {
	// TrustedMaterial returns the trust root. Nil fetches the Sigstore
	// public-good trust root through TUF, starting from the TUF root
	// embedded in sigstore-go and caching it under the user cache dir.
	TrustedMaterial func(ctx context.Context) (root.TrustedMaterial, error)
	// Identity is a regular expression for the certificate's subject
	// alternative name; empty means ReleaseIdentity.
	Identity string
	// Issuer is the OIDC issuer; empty means ReleaseIssuer.
	Issuer string
	// Options replace the verifier options. Nil is the production set:
	// one SCT, one transparency log entry, one observer timestamp. Tests
	// against a virtual Sigstore, which issues no SCTs, pass their own.
	Options []verify.VerifierOption
}

// VerifyChecksums implements [ChecksumVerifier].
func (s *Sigstore) VerifyChecksums(ctx context.Context, sums, bundleJSON []byte) error {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return fmt.Errorf("reading %s: %w", BundleName, err)
	}
	return s.VerifyEntity(ctx, &b, sums)
}

// VerifyEntity verifies a parsed signed entity over sums.
func (s *Sigstore) VerifyEntity(ctx context.Context, entity verify.SignedEntity, sums []byte) error {
	tm, err := s.trustedMaterial(ctx)
	if err != nil {
		return err
	}
	opts := s.Options
	if opts == nil {
		opts = []verify.VerifierOption{
			verify.WithSignedCertificateTimestamps(1),
			verify.WithTransparencyLog(1),
			verify.WithObserverTimestamps(1),
		}
	}
	v, err := verify.NewVerifier(tm, opts...)
	if err != nil {
		return fmt.Errorf("setting up the verifier: %w", err)
	}
	identity, issuer := s.Identity, s.Issuer
	if identity == "" {
		identity = ReleaseIdentity
	}
	if issuer == "" {
		issuer = ReleaseIssuer
	}
	id, err := verify.NewShortCertificateIdentity(issuer, "", "", identity)
	if err != nil {
		return fmt.Errorf("the expected signer: %w", err)
	}
	if _, err := v.Verify(entity, verify.NewPolicy(verify.WithArtifact(bytes.NewReader(sums)), verify.WithCertificateIdentity(id))); err != nil {
		return err
	}
	return nil
}

func (s *Sigstore) trustedMaterial(ctx context.Context) (root.TrustedMaterial, error) {
	if s.TrustedMaterial != nil {
		return s.TrustedMaterial(ctx)
	}
	return PublicGoodRoot(ctx)
}

// PublicGoodRoot fetches the Sigstore public-good trust root with TUF. The
// TUF root it starts from is embedded in sigstore-go; the metadata is cached
// in <user cache dir>/scrim/sigstore-tuf, or not at all when there is none.
func PublicGoodRoot(ctx context.Context) (root.TrustedMaterial, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	opts := tuf.DefaultOptions()
	if dir, err := os.UserCacheDir(); err == nil {
		opts.CachePath = filepath.Join(dir, "scrim", "sigstore-tuf")
	} else {
		opts.DisableLocalCache = true
	}
	tr, err := root.FetchTrustedRootWithOptions(opts)
	if err != nil {
		return nil, fmt.Errorf("fetching the Sigstore trust root (%s): %w", opts.RepositoryBaseURL, err)
	}
	if tr == nil {
		return nil, errors.New("fetching the Sigstore trust root: empty")
	}
	return tr, nil
}
