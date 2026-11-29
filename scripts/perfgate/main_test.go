package main

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var cfg = Config{
	Instructions: Limit{MaxIncrease: 0.01},
	Allocations:  Limit{MaxIncrease: 0.01, MinIncrease: 4},
	Bytes:        Limit{MaxIncrease: 0.01, MinIncrease: 4096},
	Time:         TimeConfig{Rounds: 10, SlowerBy: 0.10, Confidence: 0.95, Resamples: 2000, Seed: 1},
}

func verdicts(rows []CountRow) map[string]Verdict {
	m := map[string]Verdict{}
	for _, r := range rows {
		m[r.Row] = r.Verdict
	}
	return m
}

func TestCountsWithinThresholdPass(t *testing.T) {
	base := []Count{{Row: "a", Instructions: 1e8, Allocations: 40, Bytes: 1 << 20}}
	head := []Count{{Row: "a", Instructions: 1.009e8, Allocations: 40, Bytes: 1 << 20}}
	if v := verdicts(CompareCounts(base, head, cfg))["a"]; v != Same {
		t.Fatalf("0.9%% more instructions: %s, want same", v)
	}
}

func TestInstructionIncreaseFails(t *testing.T) {
	base := []Count{{Row: "a", Instructions: 1e8}}
	head := []Count{{Row: "a", Instructions: 1.011e8}}
	rows := CompareCounts(base, head, cfg)
	if rows[0].Verdict != Regressed || rows[0].Why[0] != "instructions" {
		t.Fatalf("1.1%% more instructions: %+v, want regressed on instructions", rows[0])
	}
}

func TestAllocationsNeedRelativeAndAbsoluteGrowth(t *testing.T) {
	base := []Count{
		{Row: "few", Instructions: 1, Allocations: 8, Bytes: 100},
		{Row: "many", Instructions: 1, Allocations: 100, Bytes: 100},
		{Row: "bytes", Instructions: 1, Allocations: 1, Bytes: 1 << 20},
	}
	head := []Count{
		// +25% but only 2 more: under min_increase.
		{Row: "few", Instructions: 1, Allocations: 10, Bytes: 100},
		{Row: "many", Instructions: 1, Allocations: 110, Bytes: 100},
		{Row: "bytes", Instructions: 1, Allocations: 1, Bytes: 2 << 20},
	}
	got := verdicts(CompareCounts(base, head, cfg))
	want := map[string]Verdict{"few": Same, "many": Regressed, "bytes": Regressed}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, want %s", k, got[k], v)
		}
	}
}

func TestNewGoneAndImprovedRows(t *testing.T) {
	base := []Count{{Row: "gone", Instructions: 5}, {Row: "faster", Instructions: 100}}
	head := []Count{{Row: "new", Instructions: 5}, {Row: "faster", Instructions: 50}}
	got := verdicts(CompareCounts(base, head, cfg))
	if got["new"] != New || got["gone"] != Gone || got["faster"] != Improved {
		t.Fatalf("got %v", got)
	}
}

// rounds makes n rounds of k samples around center, with each round's machine
// speed drawn from the shared drift (so base and head of round i share it) and
// a few slow outliers per round.
func rounds(rng *rand.Rand, drift []float64, center float64, k int) []TimeRun {
	var out []TimeRun
	for _, d := range drift {
		ns := make([]float64, k)
		for j := range ns {
			ns[j] = center * d * (1 + 0.05*rng.NormFloat64())
			if rng.IntN(10) == 0 {
				ns[j] *= 3
			}
		}
		r := TimeRun{}
		r.Rows = append(r.Rows, struct {
			Row string    `json:"row"`
			NS  []float64 `json:"ns"`
		}{Row: "x", NS: ns})
		out = append(out, r)
	}
	return out
}

func drift(rng *rand.Rand, n int) []float64 {
	d := make([]float64, n)
	for i := range d {
		// The machine slows down by up to 2.5 times between rounds.
		d[i] = 1 + 1.5*rng.Float64()
	}
	return d
}

func TestTimeVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		slow  float64
		want  Verdict
		seeds int
	}{
		{"same code on a drifting machine", 1.0, Same, 20},
		{"5% slower is inside the margin", 1.05, Same, 20},
		{"40% slower fails", 1.4, Regressed, 20},
		{"30% faster is reported", 0.7, Improved, 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for seed := range uint64(tc.seeds) {
				rng := rand.New(rand.NewPCG(seed, 7))
				d := drift(rng, 10)
				// The head of a round runs right after its base, at the same speed.
				base := rounds(rng, d, 1e7, 11)
				head := rounds(rng, d, 1e7*tc.slow, 11)
				rows := CompareTimes(base, head, cfg.Time)
				if rows[0].Verdict != tc.want {
					t.Fatalf("seed %d: %s (ratio %.3f, %.3f to %.3f), want %s", seed, rows[0].Verdict,
						rows[0].Median.Est, rows[0].Median.Lo, rows[0].Median.Hi, tc.want)
				}
			}
		})
	}
}

func write(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCompareExitStatus(t *testing.T) {
	setup := func(head float64) (string, string) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "compare.json")
		write(t, conf, cfg)
		write(t, filepath.Join(dir, "counts-base.json"), []Count{{Row: "a", Instructions: 1e8}})
		write(t, filepath.Join(dir, "counts-head.json"), []Count{{Row: "a", Instructions: head}})
		rng := rand.New(rand.NewPCG(1, 2))
		d := drift(rng, 4)
		for i, r := range rounds(rng, d, 1e6, 11) {
			write(t, filepath.Join(dir, "time", "base-"+string(rune('1'+i))+".json"), r)
		}
		for i, r := range rounds(rng, d, 1e6, 11) {
			write(t, filepath.Join(dir, "time", "head-"+string(rune('1'+i))+".json"), r)
		}
		return dir, conf
	}
	for _, tc := range []struct {
		name   string
		head   float64
		accept bool
		want   int
		says   string
	}{
		{"pass", 1e8, false, 0, "No regression."},
		{"regression", 1.05e8, false, 1, "Regressed: a (instructions)"},
		{"accepted", 1.05e8, true, 0, "accepted by the `perf:accepted` label"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, conf := setup(tc.head)
			args := []string{"compare", "-dir", dir, "-config", conf, "-report", filepath.Join(dir, "r.md")}
			if tc.accept {
				args = append(args, "-accept")
			}
			var out, errb bytes.Buffer
			if got := run(args, &out, &errb); got != tc.want {
				t.Fatalf("exit %d, want %d; stderr %s", got, tc.want, errb.String())
			}
			if !strings.Contains(out.String(), tc.says) {
				t.Fatalf("report lacks %q:\n%s", tc.says, out.String())
			}
			if !strings.Contains(out.String(), "## Time, interleaved") {
				t.Fatalf("report lacks the timing table:\n%s", out.String())
			}
		})
	}
	t.Run("missing counts", func(t *testing.T) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "compare.json")
		write(t, conf, cfg)
		var out, errb bytes.Buffer
		if got := run([]string{"compare", "-dir", dir, "-config", conf}, &out, &errb); got != 2 {
			t.Fatalf("exit %d, want 2", got)
		}
	})
}

func TestCountsOnlyHasNoTimingTable(t *testing.T) {
	md := Markdown(CompareCounts([]Count{{Row: "a", Instructions: 1}}, []Count{{Row: "a", Instructions: 1}}, cfg), nil, cfg, false)
	if strings.Contains(md, "## Time") {
		t.Fatalf("timing table without timing rounds:\n%s", md)
	}
}

func f(x float64) *float64 { return &x }

func TestTrendDirections(t *testing.T) {
	met := true
	base := Report{Schema: 1, Version: "1.4.0", Measurements: []Measurement{
		{ID: "lat", Unit: "ms", Better: "lower", P50: f(10), P99: f(20)},
		{ID: "tp", Unit: "MB/s", Better: "higher", MBps: f(1000)},
	}}
	cur := Report{Schema: 2, Version: "1.5.0", Measurements: []Measurement{
		{ID: "lat", Unit: "ms", Better: "lower", P50: f(12), P99: f(18), Met: &met},
		{ID: "tp", Unit: "MB/s", Better: "higher", MBps: f(500)},
		{ID: "new", Unit: "ms", Better: "lower", P99: f(1)},
	}}
	rows := Trend(cur, base)
	want := map[string]float64{"lat p50": 0.2, "lat p99": -0.1, "tp MB/s": 1}
	for _, r := range rows {
		w, ok := want[r.ID+" "+r.Stat]
		if !ok {
			continue
		}
		if d := r.Change - w; d > 1e-9 || d < -1e-9 {
			t.Errorf("%s %s: change %.3f, want %.3f", r.ID, r.Stat, r.Change, w)
		}
	}
	md := TrendMarkdown(cur, base, rows)
	if !strings.Contains(md, "| `new` | p99 | - |") || !strings.Contains(md, "| met |") {
		t.Fatalf("report:\n%s", md)
	}
}
