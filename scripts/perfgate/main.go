// Command perfgate reads the performance measurements of scrim's data plane
// and says what changed (docs/performance.md).
//
//	go run ./scripts/perfgate compare -dir OUT -config CONFIG [-report OUT.md] [-accept]
//	go run ./scripts/perfgate trend -current NEW.json -baseline OLD.json [-report OUT.md]
//
// compare is the pull request gate. scripts/perfgate/compare.sh builds the
// hot_paths bench (dataplane/crates/scrim-llm/benches/hot_paths.rs) at the
// head and at the merge base and leaves in OUT:
//
//   - counts-base.json and counts-head.json: per row, the instructions
//     Cachegrind counted for one run of the operation, and the heap
//     allocations and bytes requested during it;
//   - time/base-N.json and time/head-N.json (optional): the samples of each
//     row from round N of an interleaved timing run, base and head
//     alternating on the same machine.
//
// A row fails when the head executes more instructions than the base by more
// than instructions.max_increase, or allocates more (count or bytes) by more
// than its max_increase and min_increase together. Those counts are
// deterministic, so the thresholds sit just above their run-to-run spread.
// The timing comparison takes, per round, each side's median, and estimates
// the ratio head/base of the medians over the rounds with a paired bootstrap
// over the rounds; a row fails only when the lower end of that interval is
// above 1 + time.slower_by. The p99 ratio is reported with its interval and
// never fails a row. -accept reports every regression and exits 0 (the pull
// request carries the perf:accepted label).
//
// trend compares two latency reports (benches/latency_report.rs, the JSON
// each release publishes) by measurement id. It reports the change of every
// value and the targets met; it never fails, because the two numbers come
// from different runs on a shared machine.
//
// Exit status: 0 when nothing regressed (or -accept), 1 on a regression, 2 on
// a usage or input error.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

func load(path string, v any) error {
	b, err := os.ReadFile(path) //nolint:gosec // paths come from the command line
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// errf writes a message for the user; a failed write to stderr has nowhere to go.
func errf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}

// writeReport writes md to path (when set) and to w.
func writeReport(md, path string, w io.Writer) error {
	if path != "" {
		if err := os.WriteFile(path, []byte(md), 0o644); err != nil { //nolint:gosec // a report, read by people
			return err
		}
	}
	_, err := io.WriteString(w, md)
	return err
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		errf(stderr, "usage: perfgate compare|trend ...\n")
		return 2
	}
	switch args[0] {
	case "compare":
		return runCompare(args[1:], stdout, stderr)
	case "trend":
		return runTrend(args[1:], stdout, stderr)
	default:
		errf(stderr, "perfgate: unknown command %q (compare or trend)\n", args[0])
		return 2
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
