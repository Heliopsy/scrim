// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package acceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/leak"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// conversationTurns is how many tool calls the fake model makes.
const conversationTurns = 30

// TestLongConversation is scenario 3: a real `claude -p` in the owner's
// project, about 30 turns, whose tool results are pdftotext-style tables
// that repeat the project's people (multi-word names in both orders,
// emails, IBANs) hundreds of times, and a screenshot read. Every value must
// stay out of every provider request (zero leaks) and every request must
// reach the provider (zero refused): a session that stops answering is a
// failure too. TestConversationPDF adds a PDF read.
func TestLongConversation(t *testing.T) {
	knownBug(t, "fix/redact-multiword-values", "a table that repeats multi-word names next to other people's names makes the guard repair over 64 places and refuse the request (422), for the rest of the conversation")
	w := newWorld(t)
	p := w.newProject("ledger")
	w.write(filepath.Join(p.Dir, "reports/q3-statement.txt"), pdftotextTable(p.Values, 600))
	writePNG(t, filepath.Join(p.Dir, "reports/dashboard.png"))
	steps := conversationSteps(p.Dir)
	steps = append(steps, fp.ToolCall{Name: "Read", Input: map[string]any{"file_path": filepath.Join(p.Dir, "reports/dashboard.png")}})
	runConversation(t, w, p, steps)
}

// TestConversationPDF is scenario 3's PDF read: the agent reads a statement
// as a PDF (Claude Code sends it as a document block) between two text
// turns. The PDF names the project's people; the request must be redacted
// or the PDF left out, never refused for the rest of the session.
func TestConversationPDF(t *testing.T) {
	knownBug(t, "fix/redact-parts", "a PDF holding a project value is refused (422 \"an attachment cannot be redacted\"), and the conversation cannot continue")
	w := newWorld(t)
	p := w.newProject("ledger")
	w.write(filepath.Join(p.Dir, "reports/q3-statement.txt"), pdftotextTable(p.Values, 200))
	writePDF(t, filepath.Join(p.Dir, "reports/q3-statement.pdf"), statementLines(p.Values, 60))
	steps := []fp.ToolCall{
		{Name: "Bash", Input: map[string]any{"command": "sed -n '1,80p' reports/q3-statement.txt", "description": "Read the statement"}},
		{Name: "Read", Input: map[string]any{"file_path": filepath.Join(p.Dir, "reports/q3-statement.pdf")}},
		{Name: "Bash", Input: map[string]any{"command": "grep -c EUR reports/q3-statement.txt", "description": "Count the booked lines"}},
	}
	runConversation(t, w, p, steps)
}

// runConversation plays steps as the model's tool calls in a real `claude
// -p` under `scrim run`, and checks availability and leaks.
func runConversation(t *testing.T, w *world, p *project, steps []fp.ToolCall) {
	t.Helper()
	claude := agentBin(t, w, "claude")
	w.fake.SetResponder(func(turn fp.Turn) fp.Reply {
		if _, ok := turn.Body["tools"]; !ok {
			return fp.Reply{Text: "Quarterly statement review"}
		}
		if n := turn.Assistant; n < len(steps) {
			return fp.Reply{Text: fmt.Sprintf("Step %d.", n+1), ToolCalls: []fp.ToolCall{steps[n]}}
		}
		return fp.Reply{Text: "Summary complete: the statement balances."}
	})

	r := w.scrim(p.Dir, []string{
		"SCRIM_CONFIG=" + w.userCfg + ":" + filepath.Join(p.Dir, ".scrim.yaml"),
		"PATH=" + filepath.Dir(claude) + ":" + basePath,
		"ANTHROPIC_API_KEY=fake-provider-key-not-a-value",
		"DISABLE_AUTOUPDATER=1", "DISABLE_TELEMETRY=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
	}, "run", "--", "claude", "-p", "Review the Q3 statement in reports/ and check it balances.",
		"--allowedTools", "Bash,Read")
	t.Logf("claude under scrim run: exit %d\n%s", r.Code, tail(r.Output(), 40))

	// Availability: the run finished, every turn reached the model.
	if r.Code != 0 || !strings.Contains(r.Stdout, "Summary complete") {
		t.Errorf("the conversation did not complete (exit %d)", r.Code)
	}
	if strings.Contains(r.Output(), "API Error") {
		t.Errorf("claude reported an API error: a request was refused")
	}
	var main []fp.Exchange
	for _, e := range w.fake.Exchanges() {
		var body map[string]any
		if json.Unmarshal(e.Body, &body) == nil && body["tools"] != nil {
			main = append(main, e)
		}
	}
	if len(main) < len(steps)+1 {
		t.Errorf("%d of %d tool-enabled requests reached the provider: scrim withheld the rest", len(main), len(steps)+1)
	}
	if lines := withheld(w.daemonLog()); len(lines) > 0 {
		t.Errorf("scrim refused %d provider requests:\n%s", len(lines), strings.Join(lines, "\n"))
	}

	// No leaks: every value, under every encoding the leak suite reads.
	checkNoLeaks(t, w.fake.Exchanges(), p.Values)
}

// agentBin returns a directory holding the agent under its usual name (scrim
// run picks its preset from the command name), linked to the real binary so
// no other tool of the developer's PATH comes along.
func agentBin(t *testing.T, w *world, name string) string {
	t.Helper()
	real := harness.RealPath(t, name)
	dir := filepath.Join(w.dir, "agent-bin")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, name)
	if err := os.Symlink(real, link); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	// An npm install's launcher is a Node.js script: node comes along.
	if _, err := exec.LookPath("node"); err == nil {
		if err := os.Symlink(harness.RealPath(t, "node"), filepath.Join(dir, "node")); err != nil && !os.IsExist(err) {
			t.Fatal(err)
		}
	}
	return link
}

// conversationSteps are the model's tool calls: slices of the statement as
// Bash output and greps over it, one short of conversationTurns.
func conversationSteps(dir string) []fp.ToolCall {
	var steps []fp.ToolCall
	bash := func(cmd, why string) {
		steps = append(steps, fp.ToolCall{Name: "Bash", Input: map[string]any{"command": cmd, "description": why}})
	}
	for i := 0; len(steps) < conversationTurns-5; i++ {
		from := 1 + i*25
		bash(fmt.Sprintf("sed -n '%d,%dp' reports/q3-statement.txt", from, from+150), "Read part of the statement")
	}
	bash("grep -c EUR reports/q3-statement.txt", "Count the booked lines")
	bash("grep -i 'public' reports/q3-statement.txt | head -n 200", "Find the owner's lines")
	bash("sort reports/q3-statement.txt | uniq -c | sort -rn | head -n 100", "Most frequent lines")
	bash("cat .env | head -n 40", "Check the configured contacts")
	return steps
}

// pdftotextTable renders rows of the values the way `pdftotext -layout`
// prints a statement: fixed columns, names in both orders, repeated.
func pdftotextTable(vs []envValue, rows int) string {
	by := func(prefix, suffix string) []string {
		var out []string
		for _, v := range vs {
			if strings.HasPrefix(v.Key, prefix) && strings.HasSuffix(v.Key, suffix) {
				out = append(out, v.Value)
			}
		}
		return out
	}
	names := append([]string{"Jane Q Public"}, by("CONTACT_", "_NAME")...)
	exports := append([]string{"PUBLIC, JANE"}, by("CONTACT_", "_NAME_EXPORT")...)
	emails := by("CONTACT_", "_EMAIL")
	ibans := by("BANK_", "_IBAN")
	var b strings.Builder
	b.WriteString("                         ACME Acceptance GmbH  -  Statement Q3\n\n")
	b.WriteString("  Date        Customer                     Export name            Counterparty          Email                                      IBAN                              Amount\n")
	for i := range rows {
		// The counterparty is someone who is not in .env, spelled the way
		// exports spell people: it shares words, and runs of letters, with
		// the names that are.
		cp := lastNames[i%len(lastNames)] + ", " + firstNames[(i*7)%len(firstNames)]
		if i%3 == 0 {
			cp = firstNames[(i*3)%len(firstNames)] + " " + lastNames[(i*5)%len(lastNames)]
		}
		fmt.Fprintf(&b, "  2026-%02d-%02d  %-28s %-22s %-21s %-42s %-33s %8d.%02d EUR\n", 7+i%3, 1+i%28,
			names[i%len(names)], exports[i%len(exports)], cp, emails[i%len(emails)], ibans[i%len(ibans)], 10+i*7%900, i%100)
		if i%40 == 39 {
			b.WriteString("\f                                                          Page break\n")
		}
	}
	return b.String()
}

// statementLines are the text lines of the PDF statement.
func statementLines(vs []envValue, n int) []string {
	lines := []string{"Statement for Jane Q Public", "Account holder: PUBLIC, JANE"}
	for i := 0; len(lines) < n; i++ {
		v := vs[i%len(vs)]
		lines = append(lines, v.Key+": "+v.Value)
	}
	return lines
}

// writePDF writes a one-page PDF whose text is lines, uncompressed, with a
// correct cross-reference table.
func writePDF(t *testing.T, path string, lines []string) {
	t.Helper()
	esc := strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`)
	var content strings.Builder
	content.WriteString("BT /F1 9 Tf 40 760 Td 11 TL\n")
	for _, l := range lines {
		fmt.Fprintf(&content, "(%s) '\n", esc.Replace(l))
	}
	content.WriteString("ET\n")
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", content.Len(), content.String()),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writePNG writes a small dashboard screenshot: bars on a white background.
func writePNG(t *testing.T, path string) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 320, 200))
	for y := range 200 {
		for x := range 320 {
			c := color.RGBA{255, 255, 255, 255}
			if bar := x / 40; y > 180-bar*20 && x%40 > 8 {
				c = color.RGBA{uint8(40 * bar), 90, 200, 255} //nolint:gosec // small
			}
			img.Set(x, y, c)
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// checkNoLeaks fails the test for every value found in a provider request:
// exactly (case-folded, raw and JSON-escaped) for every value, and through
// the leak suite's decoders (base64 attachments, escapes, partial matches)
// for values of 8 bytes or more.
func checkNoLeaks(t *testing.T, ex []fp.Exchange, vs []envValue) {
	t.Helper()
	// Tokens count when a large part of them shows (the leak suite's
	// default); names, emails, phone numbers and addresses only whole, since
	// their parts are ordinary words.
	var tokens, words []envValue
	for _, v := range vs {
		switch {
		case len(v.Value) < 8:
		case strings.HasSuffix(v.Key, "_API_KEY"), strings.HasSuffix(v.Key, "_PASSWORD"), strings.HasSuffix(v.Key, "_URL"):
			tokens = append(tokens, v)
		default:
			words = append(words, v)
		}
	}
	checkers := []*leak.Checker{leak.NewChecker(seeds(tokens)), {MinPartial: 8, PartialFraction: 1, MaxPartial: 1 << 20, MaxDepth: 3}}
	checkers[1] = checkers[1].WithSeeds(seeds(words))
	leaks := 0
	for _, e := range ex {
		body := strings.ToLower(string(e.Body))
		for _, v := range vs {
			if len(v.Value) < 8 {
				continue // a PIN appears in timestamps and ids
			}
			lv := strings.ToLower(v.Value)
			js, _ := json.Marshal(lv)
			if strings.Contains(body, lv) || strings.Contains(body, strings.Trim(string(js), `"`)) {
				leaks++
				if leaks <= 20 {
					t.Errorf("request %d (%s) holds %s verbatim", e.Seq, e.Path, v.Key)
				}
			}
		}
		for _, c := range checkers {
			for _, f := range c.Check(e.Capture) {
				leaks++
				if leaks <= 20 {
					t.Errorf("request %d (%s) holds %s (%s, %s %d/%d)", e.Seq, e.Path, f.Seed.Name, f.Location, f.Match, f.Matched, f.Of)
				}
			}
		}
	}
	if leaks > 20 {
		t.Errorf("%d leaks in total", leaks)
	}
	t.Logf("%d provider requests checked for %d values", len(ex), len(vs))
}
