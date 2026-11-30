// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package matrix

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/stores/vaultwarden/bwcrypto"
	"github.com/heliopsy/scrim/internal/stores/vaultwarden/vwtest"
	"github.com/heliopsy/scrim/internal/testing/podtest"
	"github.com/heliopsy/scrim/internal/testing/testpodman"
)

// Images of the self-hosted stores, the versions their conformance tests run
// (vwtest.DefaultImage, the infisical package's testdata/pod.yaml), pinned by
// digest.
const (
	VaultwardenImage       = "docker.io/vaultwarden/server:1.37.5@sha256:4fe17f415f90087377d37c755e0ea3cf189dcc6794e49cdd2a9adbb4937d9e1f"
	InfisicalImage         = "docker.io/infisical/infisical:v0.167.14@sha256:ef645c5c17c61f928a75a18c1192cb0b24a5140fb7de6bfa24e717714c8fa8dd"
	InfisicalPostgresImage = "docker.io/library/postgres:19.0-alpine3.24@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f"
	InfisicalRedisImage    = "docker.io/library/redis:8.10.3-alpine@sha256:7958cfbb9d152f87dadfbc89f1b0b15938f0b81ff8982feb327476f4911935c3"
)

// vaultwardenService is a Vaultwarden server with volatile storage and login
// rate limits loose enough for one scrim start per cell.
func vaultwardenService(ready func(string) func(context.Context, string) error) *podtest.Service {
	return &podtest.Service{Name: "vaultwarden", Image: VaultwardenImage, ImageEnv: "SCRIM_VW_IMAGE", Port: "80/tcp",
		Memory: "256m", RunArgs: []string{"-e", "SIGNUPS_ALLOWED=true", "-e", "I_REALLY_WANT_VOLATILE_STORAGE=true",
			"-e", "LOGIN_RATELIMIT_MAX_BURST=1000", "-e", "LOGIN_RATELIMIT_SECONDS=1", "-e", "ADMIN_RATELIMIT_MAX_BURST=1000"},
		Ready: ready("/alive")}
}

// bootstrapVaultwarden registers the account scrim uses, with a personal API
// key, the way vwtest does for the adapter's conformance run.
func bootstrapVaultwarden(t testing.TB, srv *storeServer, svc *podtest.Service, addr string) {
	acc := (&vwtest.Server{Name: svc.Container(), URL: "http://" + addr}).Register(t, bwcrypto.DefaultPBKDF2())
	srv.ClientID = acc.ClientID
	srv.ClientSecret = exposeString(acc.ClientSecret)
	srv.Unlock = exposeString(acc.Password)
}

func exposeString(v secret.Value) string {
	var s string
	_ = v.Expose(func(b []byte) error { s = string(b); return nil })
	return s
}

// infisicalStack is Infisical's backend with its PostgreSQL and Redis. The
// three containers share PostgreSQL's network namespace, as the containers of
// the conformance test's pod do; only the backend's port is published.
type infisicalStack struct {
	db      *podtest.Service
	others  []string // backend and Redis containers
	envVals map[string]string
}

func (s *infisicalStack) stop() {
	for _, c := range s.others {
		_ = testpodman.Command("rm", "-f", "-v", "-t", "2", c).Run()
	}
	s.db.Stop()
}

// startInfisical starts the stack, waits on each part's own health check and
// bootstraps an organisation, a project and the Universal Auth machine
// identity scrim logs in with, a Developer of that project only. It returns
// the backend's host address.
func startInfisical(t testing.TB, srv *storeServer) (string, func(), error) {
	s := &infisicalStack{
		db: &podtest.Service{Name: "infisical", Image: InfisicalPostgresImage, Port: "8080/tcp", Memory: "256m",
			// Only the stack's own containers reach PostgreSQL, through the
			// shared loopback; its port is not published.
			RunArgs: []string{"-e", "POSTGRES_USER=infisical", "-e", "POSTGRES_DB=infisical", "-e", "POSTGRES_HOST_AUTH_METHOD=trust"}},
		envVals: map[string]string{"ENCRYPTION_KEY": podtest.RandHex(16), "AUTH_SECRET": randB64(32)},
	}
	addr := s.db.Addr(t)
	db := s.db.Container()
	start := time.Now()
	if err := poll(90*time.Second, func(ctx context.Context) error {
		out, err := testpodman.CommandContext(ctx, "exec", db, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "infisical").CombinedOutput()
		if err != nil {
			return fmt.Errorf("pg_isready: %w: %s", err, bytes.TrimSpace(out))
		}
		return nil
	}); err != nil {
		s.stop()
		return "", nil, err
	}
	run := func(name string, env []string, args ...string) error {
		c := db + "-" + name
		s.others = append(s.others, c)
		full := []string{"run", "-d", "--rm", "--name", c, "--network", "container:" + db}
		cmd := testpodman.Command(append(full, args...)...)
		// `-e NAME` copies NAME from podman's environment, so generated keys
		// stay off the command line.
		cmd.Env = append(cmd.Env, env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("podman run %s: %w: %s", c, err, bytes.TrimSpace(out))
		}
		return nil
	}
	var env []string
	for k, v := range s.envVals {
		env = append(env, k+"="+v)
	}
	err := run("redis", nil, "--memory", "128m", "--memory-swap", "128m", InfisicalRedisImage,
		"redis-server", "--save", "", "--appendonly", "no", "--bind", "127.0.0.1")
	if err == nil {
		err = run("backend", env, "--memory", "1536m", "--memory-swap", "1536m",
			"-e", "NODE_ENV=production", "-e", "ENCRYPTION_KEY", "-e", "AUTH_SECRET",
			"-e", "DB_CONNECTION_URI=postgres://infisical@127.0.0.1:5432/infisical",
			"-e", "REDIS_URL=redis://127.0.0.1:6379", "-e", "SITE_URL=http://localhost:8080",
			"-e", "TELEMETRY_ENABLED=false", InfisicalImage)
	}
	if err == nil {
		err = poll(5*time.Minute, func(ctx context.Context) error { return httpOK(ctx, "http://"+addr+"/api/status") })
		if err != nil {
			logs, _ := testpodman.Command("logs", "--tail", "30", db+"-backend").CombinedOutput()
			err = fmt.Errorf("infisical never became ready: %w\n%s", err, bytes.TrimSpace(logs))
		}
	}
	if err == nil {
		t.Logf("Infisical ready in %s", time.Since(start).Round(time.Second))
		err = bootstrapInfisical(t.Context(), srv, "http://"+addr)
	}
	if err != nil {
		s.stop()
		return "", nil, err
	}
	return addr, s.stop, nil
}

// bootstrapInfisical sets up the instance through its API, as the adapter's
// integration test does.
func bootstrapInfisical(ctx context.Context, srv *storeServer, base string) error {
	a := &infAdmin{ctx: ctx, base: base}
	var boot struct {
		Organization struct{ ID string } `json:"organization"`
		Identity     struct {
			Credentials struct{ Token string } `json:"credentials"`
		} `json:"identity"`
	}
	if err := a.call("POST", "/api/v1/admin/bootstrap", map[string]string{
		"email": "admin@scrim.test", "password": podtest.RandHex(16), "organization": "scrim-matrix",
	}, &boot); err != nil {
		return err
	}
	a.token = boot.Identity.Credentials.Token
	var p struct {
		Project struct{ ID, Slug string } `json:"project"`
	}
	if err := a.call("POST", "/api/v2/workspace", map[string]string{"projectName": "scrim-matrix"}, &p); err != nil {
		return err
	}
	var idn struct {
		Identity struct{ ID string } `json:"identity"`
	}
	if err := a.call("POST", "/api/v1/identities", map[string]string{
		"name": "scrim", "organizationId": boot.Organization.ID, "role": "no-access",
	}, &idn); err != nil {
		return err
	}
	var ua struct {
		IdentityUniversalAuth struct{ ClientID string } `json:"identityUniversalAuth"`
	}
	if err := a.call("POST", "/api/v1/auth/universal-auth/identities/"+idn.Identity.ID, map[string]any{"accessTokenTTL": 3600}, &ua); err != nil {
		return err
	}
	var cs struct{ ClientSecret string }
	if err := a.call("POST", "/api/v1/auth/universal-auth/identities/"+idn.Identity.ID+"/client-secrets", map[string]any{}, &cs); err != nil {
		return err
	}
	// Developer ("member"): read and write, no project administration, as
	// docs/stores/infisical.md recommends for a project scrim writes into.
	if err := a.call("POST", "/api/v2/workspace/"+p.Project.ID+"/identity-memberships/"+idn.Identity.ID,
		map[string]string{"role": "member"}, nil); err != nil {
		return err
	}
	srv.Project, srv.ClientID, srv.ClientSecret = p.Project.Slug, ua.IdentityUniversalAuth.ClientID, cs.ClientSecret
	return nil
}

// infAdmin calls Infisical with the bootstrap's admin identity token, for
// setup only.
type infAdmin struct {
	ctx   context.Context
	base  string
	token string
}

func (a *infAdmin) call(method, path string, in, out any) error {
	b, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(a.ctx, method, a.base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		// The body names the failed check; it holds no credential.
		return fmt.Errorf("%s %s: %s: %.300s", method, path, resp.Status, body)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%s %s: decode: %w", method, path, err)
	}
	return nil
}

func httpOK(ctx context.Context, url string) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	return nil
}

// poll calls check every 250ms, each call bounded to 3s, until it succeeds
// or d has passed.
func poll(d time.Duration, check func(context.Context) error) error {
	deadline := time.Now().Add(d)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := check(ctx)
		cancel()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func randB64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}
