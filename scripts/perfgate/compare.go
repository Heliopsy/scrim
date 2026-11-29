package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Config is benches/compare.json.
type Config struct {
	Instructions Limit      `json:"instructions"`
	Allocations  Limit      `json:"allocations"`
	Bytes        Limit      `json:"bytes"`
	Time         TimeConfig `json:"time"`
}

// Limit is how much a count may grow before it fails a row: by more than
// MaxIncrease (relative) and by more than MinIncrease (absolute) together.
type Limit struct {
	MaxIncrease float64 `json:"max_increase"`
	MinIncrease float64 `json:"min_increase"`
}

// TimeConfig holds the timing comparison's settings.
type TimeConfig struct {
	Rounds     int     `json:"rounds"`
	SlowerBy   float64 `json:"slower_by"`
	Confidence float64 `json:"confidence"`
	Resamples  int     `json:"resamples"`
	Seed       uint64  `json:"seed"`
}

// Count is one row of counts-base.json or counts-head.json.
type Count struct {
	Row          string  `json:"row"`
	Instructions float64 `json:"instructions"`
	Allocations  float64 `json:"allocations"`
	Bytes        float64 `json:"bytes"`
}

// TimeRun is the output of one `hot_paths time` run.
type TimeRun struct {
	Rows []struct {
		Row string    `json:"row"`
		NS  []float64 `json:"ns"`
	} `json:"rows"`
}

// Verdict of one row.
type Verdict string

// Verdicts.
const (
	Same      Verdict = "same"
	Regressed Verdict = "REGRESSED"
	Improved  Verdict = "improved"
	New       Verdict = "new"
	Gone      Verdict = "gone"
)

// CountRow compares one row's counts.
type CountRow struct {
	Row        string
	Base, Head Count
	Verdict    Verdict
	Why        []string // the counts that regressed
}

// change is head/base - 1 of one count, +Inf when only the head has any.
func change(base, head float64) float64 {
	if base == 0 {
		if head == 0 {
			return 0
		}
		return math.Inf(1)
	}
	return head/base - 1
}

func (l Limit) exceeded(base, head float64) bool {
	return change(base, head) > l.MaxIncrease && head-base > l.MinIncrease
}

// CompareCounts compares the head's counts with the base's, row by row in the
// head's order, then the rows only the base has.
func CompareCounts(base, head []Count, cfg Config) []CountRow {
	byRow := map[string]Count{}
	for _, c := range base {
		byRow[c.Row] = c
	}
	var out []CountRow
	seen := map[string]bool{}
	for _, h := range head {
		seen[h.Row] = true
		b, ok := byRow[h.Row]
		r := CountRow{Row: h.Row, Base: b, Head: h, Verdict: Same}
		switch {
		case !ok:
			r.Verdict = New
		default:
			if cfg.Instructions.exceeded(b.Instructions, h.Instructions) {
				r.Why = append(r.Why, "instructions")
			}
			if cfg.Allocations.exceeded(b.Allocations, h.Allocations) {
				r.Why = append(r.Why, "allocations")
			}
			if cfg.Bytes.exceeded(b.Bytes, h.Bytes) {
				r.Why = append(r.Why, "bytes")
			}
			if len(r.Why) > 0 {
				r.Verdict = Regressed
			} else if change(b.Instructions, h.Instructions) < -cfg.Instructions.MaxIncrease {
				r.Verdict = Improved
			}
		}
		out = append(out, r)
	}
	for _, b := range base {
		if !seen[b.Row] {
			out = append(out, CountRow{Row: b.Row, Base: b, Verdict: Gone})
		}
	}
	return out
}

// Interval is a point estimate with its bootstrap confidence interval.
type Interval struct{ Est, Lo, Hi float64 }

// TimeRow compares one row's timings.
type TimeRow struct {
	Row              string
	Rounds           int
	BaseMed, HeadMed float64 // ns, median of the rounds' medians
	Median, P99      Interval
	Verdict          Verdict
}

func median(v []float64) float64 {
	s := slices.Clone(v)
	slices.Sort(s)
	n := len(s)
	switch {
	case n == 0:
		return math.NaN()
	case n%2 == 1:
		return s[n/2]
	default:
		return (s[n/2-1] + s[n/2]) / 2
	}
}

// nearestRank is the nearest-rank q quantile of v.
func nearestRank(v []float64, q float64) float64 {
	s := slices.Clone(v)
	slices.Sort(s)
	if len(s) == 0 {
		return math.NaN()
	}
	i := int(math.Ceil(float64(len(s))*q)) - 1
	return s[max(0, min(i, len(s)-1))]
}

// pairedBootstrap estimates stat(head)/stat(base) where each side is a list
// of rounds, resampling round indices with replacement so a round of the base
// stays with the round of the head measured next to it.
func pairedBootstrap(base, head [][]float64, stat func([][]float64) float64, cfg TimeConfig) Interval {
	est := stat(head) / stat(base)
	n := len(base)
	rng := rand.New(rand.NewPCG(cfg.Seed, 0x5c41)) //nolint:gosec // resampling, not security
	ratios := make([]float64, 0, cfg.Resamples)
	b := make([][]float64, n)
	h := make([][]float64, n)
	for range cfg.Resamples {
		for i := range n {
			j := rng.IntN(n)
			b[i], h[i] = base[j], head[j]
		}
		ratios = append(ratios, stat(h)/stat(b))
	}
	slices.Sort(ratios)
	alpha := (1 - cfg.Confidence) / 2
	q := func(p float64) float64 {
		return ratios[max(0, min(int(math.Floor(p*float64(len(ratios)))), len(ratios)-1))]
	}
	return Interval{Est: est, Lo: q(alpha), Hi: q(1 - alpha)}
}

// medianOfMedians is the median over rounds of each round's median.
func medianOfMedians(rounds [][]float64) float64 {
	m := make([]float64, len(rounds))
	for i, r := range rounds {
		m[i] = median(r)
	}
	return median(m)
}

// pooledP99 is the nearest-rank p99 of every sample of every round.
func pooledP99(rounds [][]float64) float64 {
	var all []float64
	for _, r := range rounds {
		all = append(all, r...)
	}
	return nearestRank(all, 0.99)
}

// CompareTimes compares interleaved timing rounds; base[i] and head[i] are
// round i of each side.
func CompareTimes(base, head []TimeRun, cfg TimeConfig) []TimeRow {
	rounds := min(len(base), len(head))
	if rounds == 0 {
		return nil
	}
	collect := func(runs []TimeRun) (map[string][][]float64, []string) {
		m := map[string][][]float64{}
		var order []string
		for _, run := range runs[:rounds] {
			for _, r := range run.Rows {
				if _, ok := m[r.Row]; !ok {
					order = append(order, r.Row)
				}
				m[r.Row] = append(m[r.Row], r.NS)
			}
		}
		return m, order
	}
	b, _ := collect(base)
	h, order := collect(head)
	var out []TimeRow
	for _, row := range order {
		br, hr := b[row], h[row]
		if len(br) != rounds || len(hr) != rounds {
			out = append(out, TimeRow{Row: row, Verdict: New})
			continue
		}
		r := TimeRow{
			Row:     row,
			Rounds:  rounds,
			BaseMed: medianOfMedians(br),
			HeadMed: medianOfMedians(hr),
			Median:  pairedBootstrap(br, hr, medianOfMedians, cfg),
			P99:     pairedBootstrap(br, hr, pooledP99, cfg),
			Verdict: Same,
		}
		switch {
		case r.Median.Lo > 1+cfg.SlowerBy:
			r.Verdict = Regressed
		case r.Median.Hi < 1-cfg.SlowerBy:
			r.Verdict = Improved
		}
		out = append(out, r)
	}
	return out
}

func pct(x float64) string {
	if math.IsInf(x, 1) {
		return "new"
	}
	return fmt.Sprintf("%+.2f%%", x*100)
}

func millions(x float64) string { return fmt.Sprintf("%.3f M", x/1e6) }

func ms(ns float64) string {
	if ns < 1e6 {
		return fmt.Sprintf("%.1f µs", ns/1e3)
	}
	return fmt.Sprintf("%.3f ms", ns/1e6)
}

// Markdown renders the comparison.
func Markdown(counts []CountRow, times []TimeRow, cfg Config, accepted bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Performance against the merge base\n\n")
	var failed []string
	for _, r := range counts {
		if r.Verdict == Regressed {
			failed = append(failed, fmt.Sprintf("%s (%s)", r.Row, strings.Join(r.Why, ", ")))
		}
	}
	for _, r := range times {
		if r.Verdict == Regressed {
			failed = append(failed, r.Row+" (time)")
		}
	}
	switch {
	case len(failed) == 0:
		b.WriteString("No regression.\n\n")
	case accepted:
		fmt.Fprintf(&b, "Regressed, accepted by the `perf:accepted` label: %s.\n\n", strings.Join(failed, "; "))
	default:
		fmt.Fprintf(&b, "Regressed: %s. If the pull request explains why it needs this, the `perf:accepted` label lets it pass.\n\n", strings.Join(failed, "; "))
	}

	fmt.Fprintf(&b, "## Work per operation\n\nInstructions counted by Cachegrind for one run of each operation, and the heap allocations and bytes requested during it, at the merge base and at the head. A row fails when instructions grow by more than %s, allocations by more than %s and %.0f, or bytes by more than %s and %.0f.\n\n",
		pct(cfg.Instructions.MaxIncrease), pct(cfg.Allocations.MaxIncrease), cfg.Allocations.MinIncrease,
		pct(cfg.Bytes.MaxIncrease), cfg.Bytes.MinIncrease)
	b.WriteString("| row | instructions base | head | change | allocations base | head | bytes base | head | verdict |\n|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range counts {
		switch r.Verdict {
		case New:
			fmt.Fprintf(&b, "| `%s` | - | %s | - | - | %.0f | - | %.0f | new |\n", r.Row, millions(r.Head.Instructions), r.Head.Allocations, r.Head.Bytes)
		case Gone:
			fmt.Fprintf(&b, "| `%s` | %s | - | - | %.0f | - | %.0f | - | gone |\n", r.Row, millions(r.Base.Instructions), r.Base.Allocations, r.Base.Bytes)
		default:
			v := string(r.Verdict)
			if len(r.Why) > 0 {
				v += " (" + strings.Join(r.Why, ", ") + ")"
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %.0f | %.0f | %.0f | %.0f | %s |\n", r.Row,
				millions(r.Base.Instructions), millions(r.Head.Instructions), pct(change(r.Base.Instructions, r.Head.Instructions)),
				r.Base.Allocations, r.Head.Allocations, r.Base.Bytes, r.Head.Bytes, v)
		}
	}
	if len(times) > 0 {
		fmt.Fprintf(&b, "\n## Time, interleaved on this machine\n\n%d rounds, base and head alternating. Ratio is head/base of the median over the rounds of each round's median, with its %.0f%% paired bootstrap interval over the rounds; a row fails when the whole interval is above %.2f. The p99 ratio pools every round's samples and is reported only.\n\n",
			times[0].Rounds, cfg.Time.Confidence*100, 1+cfg.Time.SlowerBy)
		b.WriteString("| row | median base | median head | ratio | interval | p99 ratio | p99 interval | verdict |\n|---|---|---|---|---|---|---|---|\n")
		for _, r := range times {
			if r.Verdict == New {
				fmt.Fprintf(&b, "| `%s` | - | - | - | - | - | - | new |\n", r.Row)
				continue
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %.3f | %.3f to %.3f | %.3f | %.3f to %.3f | %s |\n", r.Row,
				ms(r.BaseMed), ms(r.HeadMed), r.Median.Est, r.Median.Lo, r.Median.Hi, r.P99.Est, r.P99.Lo, r.P99.Hi, r.Verdict)
		}
	}
	return b.String()
}

func loadTimes(dir, side string) ([]TimeRun, error) {
	var runs []TimeRun
	for i := 1; ; i++ {
		p := filepath.Join(dir, "time", fmt.Sprintf("%s-%d.json", side, i))
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			return runs, nil
		}
		var r TimeRun
		if err := load(p, &r); err != nil {
			return nil, err
		}
		runs = append(runs, r)
	}
}

func runCompare(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "directory compare.sh wrote")
	config := fs.String("config", "", "benches/compare.json")
	report := fs.String("report", "", "write the Markdown report here too")
	accept := fs.Bool("accept", false, "report regressions without failing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *config == "" {
		errf(stderr, "perfgate compare: -dir and -config are required\n")
		return 2
	}
	var cfg Config
	var base, head []Count
	for p, v := range map[string]any{
		*config:                                 &cfg,
		filepath.Join(*dir, "counts-base.json"): &base,
		filepath.Join(*dir, "counts-head.json"): &head,
	} {
		if err := load(p, v); err != nil {
			errf(stderr, "perfgate: %v\n", err)
			return 2
		}
	}
	if cfg.Time.Resamples <= 0 || cfg.Time.Confidence <= 0 || cfg.Time.Confidence >= 1 {
		errf(stderr, "perfgate: time.resamples must be positive and time.confidence in (0, 1)\n")
		return 2
	}
	tb, err := loadTimes(*dir, "base")
	var th []TimeRun
	if err == nil {
		th, err = loadTimes(*dir, "head")
	}
	if err != nil {
		errf(stderr, "perfgate: %v\n", err)
		return 2
	}
	counts := CompareCounts(base, head, cfg)
	times := CompareTimes(tb, th, cfg.Time)
	if err := writeReport(Markdown(counts, times, cfg, *accept), *report, stdout); err != nil {
		errf(stderr, "perfgate: %v\n", err)
		return 2
	}
	if Regressions(counts, times) > 0 && !*accept {
		return 1
	}
	return 0
}

// Regressions counts the rows that regressed.
func Regressions(counts []CountRow, times []TimeRow) int {
	n := 0
	for _, r := range counts {
		if r.Verdict == Regressed {
			n++
		}
	}
	for _, r := range times {
		if r.Verdict == Regressed {
			n++
		}
	}
	return n
}
