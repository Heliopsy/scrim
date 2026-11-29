package main

import (
	"flag"
	"fmt"
	"io"
	"math"
	"strings"
)

// Report is the part of a latency report's JSON trend reads. Releases up to
// 1.4 published the latency gate's JSON (schema 1), which has the same
// measurements.
type Report struct {
	Schema       int            `json:"schema"`
	Version      string         `json:"version"`
	Runner       string         `json:"runner"`
	Machine      map[string]any `json:"machine"`
	Measurements []Measurement  `json:"measurements"`
}

// Measurement is one measurement of a latency report.
type Measurement struct {
	ID     string   `json:"id"`
	Unit   string   `json:"unit"`
	Better string   `json:"better"`
	P50    *float64 `json:"p50"`
	P99    *float64 `json:"p99"`
	MBps   *float64 `json:"mbps"`
	Met    *bool    `json:"met"`
}

// TrendRow is one statistic of one measurement in both reports.
type TrendRow struct {
	ID, Stat, Unit string
	Base, Cur      float64
	// Change is relative, positive when the current value is worse.
	Change float64
	Met    *bool
}

// Trend pairs the current report's statistics with the baseline's by id.
func Trend(cur, base Report) []TrendRow {
	byID := map[string]Measurement{}
	for _, m := range base.Measurements {
		byID[m.ID] = m
	}
	var out []TrendRow
	for _, m := range cur.Measurements {
		b, ok := byID[m.ID]
		for _, s := range []struct {
			name     string
			cur, old *float64
		}{{"p50", m.P50, b.P50}, {"p99", m.P99, b.P99}, {"MB/s", m.MBps, b.MBps}} {
			if s.cur == nil {
				continue
			}
			r := TrendRow{ID: m.ID, Stat: s.name, Unit: m.Unit, Cur: *s.cur, Base: math.NaN(), Change: math.NaN(), Met: m.Met}
			if ok && s.old != nil && *s.old != 0 {
				r.Base = *s.old
				r.Change = *s.cur / *s.old - 1
				if m.Better == "higher" {
					r.Change = *s.old / *s.cur - 1
				}
			}
			out = append(out, r)
		}
	}
	return out
}

func machine(r Report) string {
	return fmt.Sprintf("%v, %v logical CPUs (runner %s)", r.Machine["cpu"], r.Machine["logical_cpus"], r.Runner)
}

// TrendMarkdown renders the trend.
func TrendMarkdown(cur, base Report, rows []TrendRow) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Latency against the previous release\n\n")
	fmt.Fprintf(&b, "This release (%s) on %s, against %s on %s. Two runs on a shared machine differ by tens of percent with no change in the code, so this table is a trend to read, not a gate; pull requests are compared with their merge base instead (docs/performance.md).\n\n",
		cur.Version, machine(cur), base.Version, machine(base))
	b.WriteString("| measurement | stat | previous | this release | change | target |\n|---|---|---|---|---|---|\n")
	for _, r := range rows {
		prev, chg := "-", "-"
		if !math.IsNaN(r.Base) {
			prev = fmt.Sprintf("%.3f %s", r.Base, r.Unit)
			chg = fmt.Sprintf("%+.1f%% (%s)", r.Change*100, map[bool]string{true: "worse", false: "better"}[r.Change > 0])
		}
		target := "-"
		if r.Met != nil && r.Stat != "p50" {
			target = map[bool]string{true: "met", false: "missed"}[*r.Met]
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %.3f %s | %s | %s |\n", r.ID, r.Stat, prev, r.Cur, r.Unit, chg, target)
	}
	return b.String()
}

func runTrend(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trend", flag.ContinueOnError)
	fs.SetOutput(stderr)
	current := fs.String("current", "", "this release's latency report JSON")
	baseline := fs.String("baseline", "", "the previous release's latency report JSON")
	report := fs.String("report", "", "write the Markdown report here too")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *current == "" || *baseline == "" {
		errf(stderr, "perfgate trend: -current and -baseline are required\n")
		return 2
	}
	var cur, base Report
	for p, v := range map[string]*Report{*current: &cur, *baseline: &base} {
		if err := load(p, v); err != nil {
			errf(stderr, "perfgate: %v\n", err)
			return 2
		}
	}
	if err := writeReport(TrendMarkdown(cur, base, Trend(cur, base)), *report, stdout); err != nil {
		errf(stderr, "perfgate: %v\n", err)
		return 2
	}
	return 0
}
