// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/leak"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// The quickstart test depends on fixes that are built on their own
// branches. Each assertion that needs one names it, so a failure says which
// fix is missing:
const (
	// The redactor replaces case variants of a value and values shorter
	// than 4 bytes as whole words, so a common word registered as a value
	// (postgres) no longer trips the guard's intervention limit.
	needCaseShort = "fix/redact-case-short"
	// Project values of any length are registered, not only those of 8
	// bytes or more.
	needAnyLength = "fix/project-values-any-length"
	// Project placeholders the model echoes in a tool call are restored
	// before the agent sees the call.
	needRestore = "feat/restore-project-values"
	// A refusal names its reason and the reference of the value.
	needRefusalReason = "feat/refusal-reason"
)

// envQuickstartAgent makes the test binary play Claude Code (TestMain).
const envQuickstartAgent = "SCRIM_E2E_QUICKSTART_AGENT"

// quickstartHome is a home directory as users have it on their first `scrim
// run claude`: no scrim configuration, and a ~/Projects tree with secrets in
// .env and compose files, one of them the word "postgres".
type quickstartHome struct {
	dir, home, projects string

	openAI, github, dbPassword leak.Seed // long, random
	six                        string    // a 6-byte random value
	// initSQL is the file the model asks the agent to read.
	initSQL string
}

const (
	pgValue    = "postgres" // POSTGRES_PASSWORD in the compose file
	shortValue = "abc"      // API_KEY in a .env
)

func newQuickstartHome(t *testing.T) *quickstartHome {
	t.Helper()
	// Unix socket paths are short: keep the directory out of t.TempDir().
	dir, err := os.MkdirTemp("", "scrim-qs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	h := &quickstartHome{
		dir:        dir,
		home:       filepath.Join(dir, "home"),
		openAI:     leak.NewSeed("quickstart/openai", leak.KindAPIKey, "sk-proj-"+randAlnum(t, 48)+"T3BlbkFJ"+randAlnum(t, 48), "sk-proj-"),
		github:     leak.Generate(leak.KindGitHubToken),
		dbPassword: leak.Generate(leak.KindDBPassword),
		// Digits at both ends so it never reads as a word or a word's part.
		six: "7" + strings.ToLower(randAlnum(t, 4)) + "3",
	}
	h.projects = filepath.Join(h.home, "Projects")
	h.initSQL = filepath.Join(h.projects, "eltpostgres", "postgres", "init.sql")
	for _, sub := range []string{"home", "run", "capture"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range h.files() {
		p := filepath.Join(h.projects, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// files are the project files under ~/Projects, by path.
func (h *quickstartHome) files() map[string]string {
	return map[string]string{
		"webapp/.env": "# webapp local settings\nOPENAI_API_KEY=" + h.openAI.Value() + "\nGITHUB_TOKEN=" + h.github.Value() +
			"\nDATABASE_URL=postgresql://webapp:" + h.dbPassword.Value() + "@localhost:5432/webapp\nLOG_LEVEL=debug\n",
		"webapp/README.md": "# webapp\n\nRun `npm start`. Settings live in .env.\n",
		"eltpostgres/docker-compose.yml": `services:
  postgres:
    image: postgres:16
    environment:
      POSTGRES_USER: airflow
      POSTGRES_PASSWORD: postgres
      POSTGRES_DB: airflow
    volumes:
      - ./postgres/init.sql:/docker-entrypoint-initdb.d/init.sql
  airflow-webserver:
    image: apache/airflow:2.10.4
    environment:
      AIRFLOW__DATABASE__SQL_ALCHEMY_CONN: postgresql+psycopg2://airflow:postgres@postgres:5432/airflow
      AIRFLOW_CONN_WAREHOUSE: postgres://etl:postgres@postgres:5432/warehouse
    depends_on: [postgres]
`,
		"eltpostgres/.env": "API_KEY=" + shortValue + "\nSESSION_SECRET=" + h.six + "\nAIRFLOW_UID=50000\n",
		"eltpostgres/postgres/init.sql": "CREATE USER etl WITH PASSWORD 'postgres';\nCREATE DATABASE warehouse OWNER etl;\n" +
			"-- PostgreSQL 16, see eltpostgres/README.md\n",
		"eltpostgres/dags/load_orders.py": "from airflow.providers.postgres.hooks.postgres import PostgresHook\n\n" +
			"# conn: postgres://etl:postgres@postgres:5432/warehouse\nhook = PostgresHook(postgres_conn_id=\"warehouse\")\n",
	}
}

// env is the environment `scrim run` starts with: HOME with no scrim
// configuration, scrim's own settings only where a test needs them (the
// fake provider, capture, ports chosen by the kernel), and the fake claude
// first on PATH.
func (h *quickstartHome) env(provider, agentDir string) []string {
	env := []string{
		"PATH=" + agentDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + h.home,
		"TERM=dumb",
		"LANG=C.UTF-8",
		"XDG_RUNTIME_DIR=" + filepath.Join(h.dir, "run"),
		"GIT_CONFIG_NOSYSTEM=1",
		"SCRIM_DATAPLANE_PATH=" + os.Getenv("SCRIM_DATAPLANE_PATH"),
		"SCRIM_PROXY_UPSTREAM_ANTHROPIC=" + provider,
		"SCRIM_PROXY_CAPTURE_DIR=" + filepath.Join(h.dir, "capture"),
		"SCRIM_PROXY_LISTEN=127.0.0.1:0",
		"SCRIM_PROXY_FORWARD_LISTEN=127.0.0.1:0",
		"SCRIM_NOTIFY_TERMINAL_ENABLED=false",
		"ANTHROPIC_API_KEY=fake-provider-key-not-a-seed",
		// scrim's ssh-agent reads the keys in the home directory of the
		// user's passwd entry, not $HOME: keep the test off them.
		"SCRIM_RUN_SSH_AGENT=false",
		// The daemon scrim run starts in the background exits soon after
		// the session (runQuickstart waits for it).
		"SCRIM_RUN_DAEMON_IDLE_TIMEOUT=1s",
	}
	if v := os.Getenv("SCRIM_E2E_RUN_NETWORK"); v != "" {
		env = append(env, "SCRIM_RUN_NETWORK="+v)
	}
	return env
}

// request is the agent's first Messages request: a system prompt in Claude
// Code's layout (scrim's own wording) naming the working directory, a
// history in which the agent already read the project's .env and compose
// files (their real contents, as a tool that bypasses the overlay would show
// them), a long tail of notes and logs with well over 100 mentions of
// Postgres, POSTGRES, PostgreSQL and eltpostgres, and a question that names
// init.sql by its path. About 200 KB.
func (h *quickstartHome) request() map[string]any {
	files := h.files()
	var listing strings.Builder
	for _, name := range []string{"webapp/.env", "webapp/README.md", "eltpostgres/.env", "eltpostgres/docker-compose.yml",
		"eltpostgres/dags/load_orders.py", "eltpostgres/postgres/init.sql"} {
		fmt.Fprintf(&listing, "==> %s <==\n%s\n", name, files[name])
	}
	system := "You are a coding agent running in the user's terminal.\n\n" +
		"You help the user read, run and change the code in their projects.\n\n" +
		"<env>\nWorking directory: " + h.projects + "\nIs directory a git repo: No\nPlatform: linux\n" +
		"Today's date: 2026-12-09\n</env>\n\n<directoryStructure>\n- " + h.projects + "/\n  - eltpostgres/\n" +
		"    - dags/\n      - load_orders.py\n    - docker-compose.yml\n    - postgres/\n      - init.sql\n" +
		"  - webapp/\n    - README.md\n</directoryStructure>\n"

	var notes strings.Builder
	notes.WriteString("<system-reminder>\nNotes the user keeps in eltpostgres/NOTES.md:\n\n")
	notes.WriteString("The fabric of the pipeline: crabcakes orders land in the abcdef bucket. The test API key is " +
		shortValue + ", rotate it. Ask about the abc rotation on Monday.\n\n")
	mentions := []string{
		"Postgres is the warehouse; Airflow keeps its metadata in the same Postgres instance.",
		"POSTGRES_USER and POSTGRES_DB come from the compose file; POSTGRES is also the service name prefix.",
		"PostgreSQL 16 runs in the container named postgres; upgrade PostgreSQL before Airflow.",
		"eltpostgres is the folder; the eltpostgres DAGs load orders into Postgres.",
		"Restart the postgres service with `docker compose restart postgres` when POSTGRES_PASSWORD changes.",
	}
	for i := range 40 {
		fmt.Fprintf(&notes, "%d. %s\n", i+1, mentions[i%len(mentions)])
	}
	notes.WriteString("\nAirflow scheduler log:\n")
	for i := 0; notes.Len() < 190_000; i++ {
		fmt.Fprintf(&notes, "[2026-12-08T10:%02d:%02d.%03d+0000] {taskinstance.py:1234} INFO - Marking task as SUCCESS. "+
			"dag_id=load_orders, task_id=extract_batch_%04d, run_id=scheduled__2026-12-08T10:00:00+00:00\n", i/60%60, i%60, i%1000, i)
		if i%40 == 0 {
			fmt.Fprintf(&notes, "[2026-12-08T10:%02d:%02d.000+0000] {base.py:84} INFO - Using connection ID 'warehouse' "+
				"for task execution. Postgres host postgres, schema warehouse (eltpostgres)\n", i/60%60, i%60)
		}
	}
	notes.WriteString("</system-reminder>\n")

	return map[string]any{
		"model":      "claude-sonnet-4-5",
		"max_tokens": 32000,
		"stream":     false,
		"system":     []any{map[string]any{"type": "text", "text": system}},
		"tools": []any{
			map[string]any{"name": "Bash", "description": "Executes a given bash command.",
				"input_schema": map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}}},
			map[string]any{"name": "Read", "description": "Reads a file from the local filesystem.",
				"input_schema": map[string]any{"type": "object", "properties": map[string]any{"file_path": map[string]any{"type": "string"}}}},
		},
		"messages": []any{
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "text": notes.String()},
				map[string]any{"type": "text", "text": "Why does the eltpostgres DAG fail to reach Postgres? Look at the env and compose files."},
			}},
			map[string]any{"role": "assistant", "content": []any{
				map[string]any{"type": "text", "text": "Reading the settings."},
				map[string]any{"type": "tool_use", "id": "toolu_01quickstart", "name": "Bash",
					"input": map[string]any{"command": "head -n 50 webapp/.env webapp/README.md eltpostgres/.env eltpostgres/docker-compose.yml eltpostgres/dags/load_orders.py eltpostgres/postgres/init.sql"}},
			}},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "toolu_01quickstart", "content": listing.String()},
				map[string]any{"type": "text", "text": "Open " + h.initSQL + " and check the user it creates."},
			}},
		},
	}
}

// quickstartModel asks for the file the user named, by the path it saw in
// the request (with whatever placeholders scrim put in it), then finishes.
func quickstartModel(t fp.Turn) fp.Reply {
	if t.Assistant >= 2 {
		return fp.Reply{Text: "Done."}
	}
	m := initSQLPath.FindStringSubmatch(lastUserText(t.Body))
	if m == nil {
		return fp.Reply{Text: "No file named."}
	}
	return fp.Reply{Text: "Reading init.sql.", ToolCalls: []fp.ToolCall{{Name: "Read", Input: map[string]any{"file_path": m[1]}}}}
}

var initSQLPath = regexp.MustCompile(`Open (\S+/init\.sql) and`)

// lastUserText is the text of the last user message's text blocks.
func lastUserText(body map[string]any) string {
	msgs, _ := body["messages"].([]any)
	for i := len(msgs) - 1; i >= 0; i-- {
		m, _ := msgs[i].(map[string]any)
		if m["role"] != "user" {
			continue
		}
		var b strings.Builder
		blocks, _ := m["content"].([]any)
		for _, bl := range blocks {
			if bm, _ := bl.(map[string]any); bm["type"] == "text" {
				s, _ := bm["text"].(string)
				b.WriteString(s)
			}
		}
		return b.String()
	}
	return ""
}

// agentReport is what the fake claude prints on its standard output.
type agentReport struct {
	Statuses  []int    `json:"statuses"`
	Errors    []string `json:"errors"` // response bodies of refused requests
	ReadPath  string   `json:"read_path"`
	ReadError string   `json:"read_error"`
}

// quickstartAgent plays Claude Code under scrim run: it sends the request
// the test wrote, with the headers Claude Code sends (ANTHROPIC_CUSTOM_HEADERS
// identifies the session), runs the Read the model asks for, sends the
// result back and prints what happened as JSON.
func quickstartAgent() int {
	var rep agentReport
	defer func() { _ = json.NewEncoder(os.Stdout).Encode(rep) }()
	raw, err := os.ReadFile(os.Getenv("SCRIM_E2E_QUICKSTART_REQUEST"))
	if err != nil {
		rep.Errors = append(rep.Errors, err.Error())
		return 1
	}
	var req map[string]any
	if err := json.Unmarshal(raw, &req); err != nil {
		rep.Errors = append(rep.Errors, err.Error())
		return 1
	}
	send := func() map[string]any {
		body, _ := json.Marshal(req)
		hr, _ := http.NewRequest(http.MethodPost, strings.TrimRight(os.Getenv("ANTHROPIC_BASE_URL"), "/")+"/v1/messages?beta=true", bytes.NewReader(body))
		hr.Header.Set("Content-Type", "application/json")
		hr.Header.Set("anthropic-version", "2023-06-01")
		hr.Header.Set("x-api-key", os.Getenv("ANTHROPIC_API_KEY"))
		for line := range strings.SplitSeq(os.Getenv("ANTHROPIC_CUSTOM_HEADERS"), "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				hr.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
		resp, err := (&http.Client{Timeout: 2 * time.Minute}).Do(hr)
		if err != nil {
			rep.Errors = append(rep.Errors, err.Error())
			return nil
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		rep.Statuses = append(rep.Statuses, resp.StatusCode)
		if resp.StatusCode != http.StatusOK {
			rep.Errors = append(rep.Errors, string(b))
			return nil
		}
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return out
	}
	resp := send()
	if resp == nil {
		return 0
	}
	content, _ := resp["content"].([]any)
	var id string
	for _, c := range content {
		if cm, _ := c.(map[string]any); cm["type"] == "tool_use" && cm["name"] == "Read" {
			id, _ = cm["id"].(string)
			in, _ := cm["input"].(map[string]any)
			rep.ReadPath, _ = in["file_path"].(string)
		}
	}
	if id == "" {
		return 0
	}
	result, err := os.ReadFile(rep.ReadPath)
	text := string(result)
	if err != nil {
		rep.ReadError = err.Error()
		text = "<tool_use_error>File does not exist.</tool_use_error>"
	}
	msgs, _ := req["messages"].([]any)
	req["messages"] = append(msgs,
		map[string]any{"role": "assistant", "content": content},
		map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": id, "content": text}}})
	send()
	return 0
}

// TestQuickstartRealisticHome is a user's first `scrim run claude` from
// ~/Projects without a configuration file: the project scan registers every
// value in the .env and compose files below, one of them "postgres", and
// Claude Code's request (its whole context, ~200 KB) mentions Postgres in
// every case well over 100 times. The request must be forwarded, hold none
// of the values (any case, any length), keep words that merely contain a
// short value, and the model's tool call by a path holding a placeholder
// must reach the agent as the real path.
func TestQuickstartRealisticHome(t *testing.T) {
	harness.Require(t)
	h := newQuickstartHome(t)

	fake := fp.New(fp.Options{Responder: quickstartModel})
	provider := httptest.NewServer(fake)
	t.Cleanup(provider.Close)

	// The fake claude: this test binary in agent mode, named claude so scrim
	// run picks the Claude Code preset.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	agentDir := filepath.Join(h.dir, "bin")
	reqFile := filepath.Join(h.dir, "request.json")
	reqBody, err := json.Marshal(h.request())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(agentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reqFile, reqBody, 0o600); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("#!/bin/sh\n%s=1 SCRIM_E2E_QUICKSTART_REQUEST=%q exec %q -test.run='^$'\n", envQuickstartAgent, reqFile, self)
	if err := os.WriteFile(filepath.Join(agentDir, "claude"), []byte(script), 0o700); err != nil { //nolint:gosec // an executable script
		t.Fatal(err)
	}
	t.Logf("first request: %d bytes, %d mentions of postgres in any case", len(reqBody),
		len(regexp.MustCompile(`(?i)postgres`).FindAllIndex(reqBody, -1)))

	r := runQuickstart(t, h, provider.URL, agentDir)
	t.Logf("scrim run claude: exit %d\n%s", r.Code, r.Stderr)
	var rep agentReport
	if line := lastLine(r.Stdout); json.Unmarshal([]byte(line), &rep) != nil {
		t.Fatalf("the fake claude printed no report (exit %d):\n%s", r.Code, r.Output())
	}

	// 1. Forwarded, not refused. On main the guard withholds the request
	// (TooManyInterventions): every case variant of "postgres" is a match.
	refused := false
	for i, st := range rep.Statuses {
		if st != http.StatusOK {
			refused = true
			t.Errorf("[%s] request %d refused with %d: %s", needCaseShort, i+1, st, firstErr(rep.Errors))
		}
	}
	if len(rep.Statuses) == 0 {
		t.Errorf("the agent's request failed: %v", rep.Errors)
	}
	// 1b. A refusal says why and which value (only checked when refused).
	if refused {
		for _, e := range rep.Errors {
			if !strings.Contains(e, "project://") || !regexp.MustCompile(`(?i)reason|too many|intervention`).MatchString(e) {
				t.Errorf("[%s] the refusal does not name its reason and the value's reference: %s", needRefusalReason, e)
			}
		}
	}

	ex := fake.Exchanges()
	if len(ex) == 0 {
		t.Fatalf("no request reached the provider, nothing more to check")
	}
	// Checked as text: every string of the JSON bodies, so a JSON escape
	// (\n) is not read as part of a word.
	var sent []string
	for _, e := range ex {
		sent = append(sent, jsonText(e.Body))
	}
	captures := captured(t, filepath.Join(h.dir, "capture"))
	if len(captures) == 0 {
		t.Error("scrim captured nothing")
	}
	for _, b := range captures {
		sent = append(sent, jsonText(b))
	}

	// 2. The long random values: none, under any encoding the leak suite
	// knows. These are registered on main already.
	checker := leak.NewChecker([]leak.Seed{h.openAI, h.github, h.dbPassword})
	for _, e := range ex {
		if f := checker.Check(e.Capture); len(f) > 0 {
			raw, _ := json.Marshal(f)
			t.Errorf("leak in provider request %d: %s", e.Seq, raw)
		}
	}
	for i, b := range captures {
		if f := checker.Check(leak.Capture{Body: b}); len(f) > 0 {
			raw, _ := json.Marshal(f)
			t.Errorf("leak in scrim capture %d: %s", i, raw)
		}
	}

	// 3. The values that are words or short, in anything the provider
	// received or scrim captured: a value of 4 bytes or more nowhere in any
	// case, inside longer words too (eltpostgres, PostgreSQL); a shorter one
	// not as a word of its own.
	for _, c := range []struct {
		name, value, need string
		word              bool
	}{
		{"POSTGRES_PASSWORD", pgValue, needCaseShort, false},
		{"API_KEY (3 bytes)", shortValue, needAnyLength + ", " + needCaseShort, true},
		{"SESSION_SECRET (6 bytes)", h.six, needAnyLength, false},
	} {
		pat := `(?i)` + regexp.QuoteMeta(c.value)
		if c.word {
			pat = `(?i)(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(c.value) + `([^A-Za-z0-9_]|$)`
		}
		re := regexp.MustCompile(pat)
		for i, b := range sent {
			// A placeholder's name may spell the value (it is made from the
			// reference, ...-yml-postgres:...); it is not a leak.
			b = fp.DefaultPlaceholderPattern.ReplaceAllString(b, "⟦⟧")
			if locs := re.FindAllStringIndex(b, -1); len(locs) > 0 {
				t.Errorf("[%s] %s: %d occurrences in sent body %d, first: %q", c.need, c.name, len(locs), i, around(b, locs[0]))
			}
		}
	}

	first := sent[0]
	// 4. Replaced where the files hold them: by a placeholder, or for a
	// value of a known format by a stand-in of the same shape.
	for _, c := range []struct{ key, line, value, need string }{
		{"OPENAI_API_KEY", `OPENAI_API_KEY=`, h.openAI.Value(), "main"},
		{"GITHUB_TOKEN", `GITHUB_TOKEN=`, h.github.Value(), "main"},
		// The key is itself a case variant of the value: a redactor that
		// reads "_" as a word boundary may replace that part of it too.
		{"POSTGRES_PASSWORD", `\S*_PASSWORD: `, pgValue, "main"},
		{"API_KEY", `API_KEY=`, shortValue, needAnyLength},
		{"SESSION_SECRET", `SESSION_SECRET=`, h.six, needAnyLength},
	} {
		m := regexp.MustCompile(`(?m)^\s*` + c.line + `(\S+)$`).FindStringSubmatch(first)
		switch {
		case m == nil:
			t.Errorf("[%s] no %s line in the first request", c.need, c.key)
		case m[1] == c.value:
			t.Errorf("[%s] %s reached the provider unreplaced", c.need, c.key)
		default:
			t.Logf("%s reached the provider as %s", c.key, m[1])
		}
	}

	// 5. A short value inside a longer word is left alone; a value of 4
	// bytes or more is replaced inside one too, keeping the rest of the word
	// (PostgreSQL arrives as a placeholder followed by QL).
	for _, w := range []string{"crabcakes", "abcdef", "fabric"} {
		if !strings.Contains(first, w) {
			t.Errorf("[%s] %q was changed in the first request", needCaseShort, w)
		}
	}
	if !regexp.MustCompile(`⟦scrim:[^⟧\s]{1,200}⟧QL`).MatchString(first) {
		t.Errorf("[%s] PostgreSQL did not arrive as a placeholder followed by QL", needCaseShort)
	}

	// 6. The model asked for init.sql by the path it saw, with a placeholder
	// where "postgres" stands as a directory name; the agent must get the
	// real path back and read the file.
	if rep.ReadPath != h.initSQL {
		t.Errorf("[%s] the Read call reached the agent as %q, want %q (read error: %s)", needRestore, rep.ReadPath, h.initSQL, rep.ReadError)
	}
	if len(ex) < 2 {
		t.Errorf("[%s] the tool result never reached the provider (%d requests)", needRestore, len(ex))
	} else if last := toolResults(t, ex[len(ex)-1].Body); len(last) < 2 || !strings.Contains(last[len(last)-1], "CREATE USER etl WITH PASSWORD") {
		t.Errorf("[%s] the last tool result is not init.sql: %.200q", needRestore, last[len(last)-1:])
	}
}

// runQuickstart runs `scrim run claude` in ~/Projects with no --config: scrim
// starts its own daemon for the run and stops it when the agent exits.
func runQuickstart(t *testing.T, h *quickstartHome, provider, agentDir string) harness.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Getenv("SCRIM_E2E_SCRIM"), "run", "claude") //nolint:gosec // the binary under test
	cmd.Dir = h.projects
	cmd.Env = h.env(provider, agentDir)
	cmd.Stdin = strings.NewReader("")
	var out, errb harness.SyncBuffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	r := harness.Result{Stdout: out.String(), Stderr: errb.String()}
	if err != nil {
		r.Code = cmd.ProcessState.ExitCode()
	}
	// The run's daemon logs to its state directory. It runs in the
	// background and exits a second after the session: wait for that, and
	// stop it if it does not, before the test's directory goes.
	t.Cleanup(func() {
		info := filepath.Join(h.dir, "run", "scrim", "daemon.json")
		for i := 0; i < 100; i++ {
			if _, err := os.Stat(info); err != nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		var d struct {
			PID int `json:"pid"`
		}
		if b, err := os.ReadFile(info); err == nil && json.Unmarshal(b, &d) == nil && d.PID > 0 {
			t.Errorf("the background daemon (pid %d) did not exit after the session", d.PID)
			_ = syscall.Kill(d.PID, syscall.SIGTERM)
			time.Sleep(time.Second)
		}
		if log, err := os.ReadFile(filepath.Join(h.home, ".local/state/scrim/run-daemon.log")); err == nil && t.Failed() {
			t.Logf("run daemon log:\n%s", log)
		}
	})
	return r
}

// captured returns every file scrim's capture mode wrote.
func captured(t *testing.T, dir string) [][]byte {
	t.Helper()
	var out [][]byte
	err := filepath.WalkDir(dir, func(p string, de fs.DirEntry, err error) error {
		if err != nil || !de.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // test output
		if err != nil {
			return err
		}
		out = append(out, b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

func firstErr(errs []string) string {
	if len(errs) == 0 {
		return ""
	}
	return errs[0]
}

// around is the text near a match, for a failure message. It is only ever
// called on a leak of a value this test generated or a fixed word.
func around(s string, loc []int) string {
	return strings.ToValidUTF8(s[max(0, loc[0]-40):min(len(s), loc[1]+40)], "")
}

// jsonText is every string in a JSON document (keys included), one per
// line; a body that is not JSON is returned as it is.
func jsonText(b []byte) string {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return string(b)
	}
	var out strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			out.WriteString(x)
			out.WriteByte('\n')
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for k, e := range x {
				out.WriteString(k)
				out.WriteByte('\n')
				walk(e)
			}
		}
	}
	walk(v)
	return out.String()
}

func randAlnum(t *testing.T, n int) string {
	t.Helper()
	// leak's own alphabet through a seed of a kind made of it.
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(leak.Generate(leak.KindDBPassword).Value())
	}
	return b.String()[:n]
}
