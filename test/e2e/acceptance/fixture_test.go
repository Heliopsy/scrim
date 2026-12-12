// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package acceptance

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"

	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/leak"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/stores"
	"github.com/heliopsy/scrim/internal/stores/sops"
)

// envValue is one line of the fixture's .env.
type envValue struct {
	Key, Value string
	// Watched values are long enough for scrim to watch them on egress
	// (8 bytes or more, and not a word of letters under 12 bytes).
	Watched bool
}

// Synthetic name parts. None is a real person's name on purpose: the
// combinations are generated and carry a random token where it matters.
var (
	firstNames = []string{"Jane", "John", "Maria", "Ahmed", "Yuki", "Olga", "Pierre", "Ingrid", "Kwame", "Lucia",
		"Mateo", "Svetlana", "Hiroshi", "Fatima", "Bjorn", "Amara", "Dmitri", "Chloe", "Ravi", "Elena"}
	lastNames = []string{"Public", "Doe", "Roe", "Testperson", "Placeholder", "Sample", "Example", "Fakename",
		"Dummy", "Specimen", "Mockridge", "Stubbington", "Fixturova", "Synthetic", "Nobody", "Whoever"}
	streets = []string{"Elm Street", "Harbour Road", "Mill Lane", "Station Square", "Lindenallee", "Rue des Fleurs"}
	cities  = []string{"Springfield", "Shelbyville", "Ogdenville", "North Haverbrook", "Capital City"}
)

// seedEnv names a fixture seed: the generated values (and so a failure that
// depends on them) repeat with the seed a failed run logged.
const seedEnv = "ACCEPTANCE_SEED"

var (
	rngMu sync.Mutex
	rng   *mrand.Rand
	seed  uint64
)

// fixtureSeed returns the seed of this run, from ACCEPTANCE_SEED or random,
// and restarts the generator from it, so each test's values depend on the
// seed only, not on the tests that ran before it.
func fixtureSeed(t *testing.T) uint64 {
	rngMu.Lock()
	defer rngMu.Unlock()
	if rng == nil {
		if v := os.Getenv(seedEnv); v != "" {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				t.Fatalf("%s=%q: %v", seedEnv, v, err)
			}
			seed = n
		} else {
			var b [8]byte
			_, _ = rand.Read(b[:])
			seed = binary.LittleEndian.Uint64(b[:])
		}
	}
	rng = mrand.New(mrand.NewPCG(seed, seed))
	return seed
}

// intn returns a random int in [0, n) from the run's seeded generator.
func intn(n int) int {
	rngMu.Lock()
	defer rngMu.Unlock()
	return rng.IntN(n)
}

// pick returns a random element.
func pick(xs []string) string { return xs[intn(len(xs))] }

// digits returns n random decimal digits.
func digits(n int) string {
	var b strings.Builder
	for range n {
		b.WriteByte(byte('0' + intn(10)))
	}
	return b.String()
}

// token returns n random hex characters.
func token(n int) string {
	b := make([]byte, (n+1)/2)
	for i := range b {
		b[i] = byte(intn(256))
	}
	return hex.EncodeToString(b)[:n]
}

// fixtureValues generates about 300 values of the shapes a real .env holds:
// people's names in both orders (multi-word, with a middle initial, and
// "LAST, FIRST" as an export writes them), emails, URLs with credentials,
// IBANs, phone numbers, addresses, API keys, passwords, PINs and account
// numbers. Two names are fixed, "Jane Q Public" and "PUBLIC, JANE", as the
// cases that broke redaction; the rest are random so no run reuses a value.
func fixtureValues() []envValue {
	var vs []envValue
	add := func(k, v string, watched bool) { vs = append(vs, envValue{Key: k, Value: v, Watched: watched}) }
	add("OWNER_NAME", "Jane Q Public", false)
	add("OWNER_NAME_EXPORT", "PUBLIC, JANE", false)
	add("OWNER_EMAIL", "jane.q.public."+token(6)+"@mail.acceptance.example", true)
	seen := map[string]bool{"Jane Q Public": true}
	for i := 0; len(vs) < 300; i++ {
		first, last := pick(firstNames), pick(lastNames)
		mid := string(rune('A' + i%26))
		full := first + " " + mid + " " + last
		if seen[full] {
			full = first + " " + mid + ". " + last + " " + strings.ToUpper(token(2))
		}
		seen[full] = true
		n := fmt.Sprintf("%03d", i)
		switch i % 10 {
		case 0:
			add("CONTACT_"+n+"_NAME", full, false)
		case 1:
			add("CONTACT_"+n+"_NAME_EXPORT", strings.ToUpper(last)+", "+strings.ToUpper(first), false)
		case 2:
			add("CONTACT_"+n+"_EMAIL", strings.ToLower(first+"."+last)+"."+token(4)+"@corp.acceptance.example", true)
		case 3:
			add("SERVICE_"+n+"_URL", "https://svc"+n+":"+token(20)+"@api"+n+".acceptance.example/v1", true)
		case 4:
			add("BANK_"+n+"_IBAN", "DE"+digits(2)+" "+digits(4)+" "+digits(4)+" "+digits(4)+" "+digits(4)+" "+digits(2), true)
		case 5:
			add("CONTACT_"+n+"_PHONE", "+49 "+digits(3)+" "+digits(7), true)
		case 6:
			add("CONTACT_"+n+"_ADDRESS", digits(2)+" "+pick(streets)+", "+digits(5)+" "+pick(cities), true)
		case 7:
			add("SERVICE_"+n+"_API_KEY", "ak_live_"+token(32), true)
		case 8:
			add("SERVICE_"+n+"_PASSWORD", "Pw-"+token(6)+"-"+token(6)+"!", true)
		case 9:
			add("ACCOUNT_"+n+"_PIN", digits(4), false)
		}
	}
	return vs
}

// seeds returns the values as leak seeds, for the leak checker.
func seeds(vs []envValue) []leak.Seed {
	out := make([]leak.Seed, 0, len(vs))
	for _, v := range vs {
		out = append(out, leak.NewSeed(v.Key, leak.KindPassword, v.Value))
	}
	return out
}

// dotenv renders values as a .env file, quoting values with spaces or
// commas the way people do.
func dotenv(vs []envValue) string {
	var b strings.Builder
	b.WriteString("# Local secrets, never committed.\n")
	for _, v := range vs {
		if strings.ContainsAny(v.Value, " ,!") {
			fmt.Fprintf(&b, "%s=%q\n", v.Key, v.Value)
			continue
		}
		fmt.Fprintf(&b, "%s=%s\n", v.Key, v.Value)
	}
	return b.String()
}

// project is a fixture repository with a bare remote.
type project struct {
	Dir    string
	Remote string
	Values []envValue
	// SopsValue is the plaintext of the sops file's one field.
	SopsValue string
}

// newProject creates the owner's kind of project: a git repository whose
// committed `.scrim.yaml` is a symbolic link to a tracked config file that
// treats every key of `.env` as a secret and declares a sops store over the
// repository's committed, encrypted secrets file; `.gitignore` ignores
// `.env`, which holds the values. It is pushed to a bare remote, and a
// second clone pushes one more commit, so the working copy is behind.
func (w *world) newProject(name string) *project {
	t := w.t
	t.Helper()
	p := &project{Dir: filepath.Join(w.dir, name), Remote: filepath.Join(w.dir, name+".git"), Values: fixtureValues()}

	// The age key lives outside the repository, as the owner's does.
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(w.home, ".config/sops/age/"+name+".agekey")
	w.write(keyFile, "# acceptance test throwaway key\n"+id.String()+"\n")

	w.write(filepath.Join(p.Dir, ".gitignore"), "# Secrets: plaintext never leaves this machine.\n.env\n*.agekey\n*.dec.yaml\n/.scrim.local.yaml\n")
	w.write(filepath.Join(p.Dir, ".env"), dotenv(p.Values))
	w.write(filepath.Join(p.Dir, "README.md"), "# "+name+"\n\nAcceptance fixture.\n")
	w.write(filepath.Join(p.Dir, "app/main.py"), "import os\n\nprint(os.environ.get('OWNER_NAME', 'nobody'))\n")
	w.write(filepath.Join(p.Dir, ".sops.yaml"), "creation_rules:\n  - path_regex: secrets/.*\\.enc\\.yaml$\n    age: "+id.Recipient().String()+"\n")
	w.write(filepath.Join(p.Dir, "_setup/scrim/config.yaml"), fmt.Sprintf(`# scrim for %[1]s: every value in .env is a secret, whatever its key.
apiVersion: scrim.dev/v1
kind: Config
stores:
  %[1]s:
    kind: sops
    root: %[2]s/secrets
    age-identity: file:%[3]s
    redact:
      - %[1]s://secrets.enc.yaml
run:
  project-files:
    - "all-keys:.env"
`, name, p.Dir, keyFile))
	if err := os.Symlink("_setup/scrim/config.yaml", filepath.Join(p.Dir, ".scrim.yaml")); err != nil {
		t.Fatal(err)
	}
	p.SopsValue = "sops-" + token(24)
	writeSops(t, filepath.Join(p.Dir, "secrets"), id, "secrets.enc.yaml", map[string]string{"deploy_token": p.SopsValue})

	w.git(w.dir, "init", "-q", "--bare", "-b", "main", p.Remote)
	w.git(p.Dir, "init", "-q", "-b", "main")
	w.git(p.Dir, "add", "-A")
	w.git(p.Dir, "commit", "-q", "-m", "initial")
	w.git(p.Dir, "remote", "add", "origin", p.Remote)
	w.git(p.Dir, "push", "-q", "-u", "origin", "main")
	if out := w.git(p.Dir, "ls-files", "-s", ".scrim.yaml"); !strings.HasPrefix(out, "120000 ") {
		t.Fatalf(".scrim.yaml is not committed as a symbolic link: %q", out)
	}
	for _, f := range []string{".env"} {
		if out := w.git(p.Dir, "ls-files", f); out != "" {
			t.Fatalf("%s is tracked", f)
		}
	}

	// A colleague pushes a commit: the working copy is now behind.
	other := filepath.Join(w.dir, name+"-colleague")
	w.git(w.dir, "clone", "-q", p.Remote, other)
	w.write(filepath.Join(other, "CHANGELOG.md"), "# Changelog\n\n- colleague's change\n")
	w.git(other, "add", "CHANGELOG.md")
	w.git(other, "commit", "-q", "-m", "colleague's change")
	w.git(other, "push", "-q", "origin", "main")
	return p
}

// git runs git as the user outside any session and returns its trimmed
// output.
func (w *world) git(dir string, args ...string) string {
	w.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir, cmd.Env = dir, w.env()
	out, err := cmd.CombinedOutput()
	if err != nil {
		w.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// writeSops writes an encrypted file with scrim's own sops writer, the way
// `sops -e` would.
func writeSops(t *testing.T, root string, id *age.X25519Identity, file string, fields map[string]string) {
	t.Helper()
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	resolve := func(context.Context, config.SecretRef) (secret.Value, error) {
		return secret.FromString(id.String() + "\n"), nil
	}
	a, err := sops.New("fixture", sops.Config{Root: root, Format: sops.FormatYAML, Writable: true,
		Recipients: []string{id.Recipient().String()}, AgeIdentity: "env:UNUSED"}, resolve)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	vals := map[string]secret.Value{}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vals[k] = secret.FromString(fields[k])
	}
	ref, err := stores.ParseRef("fixture://" + file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write(t.Context(), ref, vals, stores.WriteOptions{}); err != nil {
		t.Fatalf("write the sops file: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(root, file)) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "ENC[AES256_GCM,") || strings.Contains(string(b), fields[keys[0]]) {
		t.Fatalf("%s is not sops-encrypted", file)
	}
}
