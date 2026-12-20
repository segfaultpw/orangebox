package timingtest

import (
	"fmt"
	"hash/fnv"
	"strings"
	"testing"
	"time"
)

// recorder is a testing.TB that keeps what Errorf reports instead of
// failing the test that runs it.
type recorder struct {
	testing.TB
	errs []string
}

func (r *recorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

func (r *recorder) Helper() {}

// fixed returns the durations in turn, the last one for every call past
// them, and counts the calls.
func fixed(calls *int, ds ...time.Duration) func() time.Duration {
	return func() time.Duration {
		d := ds[min(*calls, len(ds)-1)]
		*calls++
		return d
	}
}

func TestReferenceTime(t *testing.T) {
	for range 3 {
		t.Logf("reference workload: median %v of %d runs; the constant is %v", measureReference(), referenceRuns, referenceTime)
	}
	if f := Factor(t); f < 1 || f > MaxFactor {
		t.Fatalf("factor %v outside [1, %v]", f, MaxFactor)
	}
	if Factor(t) != Factor(t) {
		t.Fatal("the factor changed between two uses")
	}
}

// TestReferenceWork: the workload is FNV-1a, over every byte it is given.
func TestReferenceWork(t *testing.T) {
	buf := referenceBuffer()
	h := fnv.New64a()
	for range 2 {
		_, _ = h.Write(buf)
	}
	if got, want := referenceWork(buf, 2), h.Sum64(); got != want {
		t.Fatalf("referenceWork = %x, FNV-1a = %x", got, want)
	}
	if len(buf) != referenceBytes || buf[0] == buf[1] {
		t.Fatalf("reference buffer of %d bytes starting %x", len(buf), buf[:2])
	}
}

func TestClamp(t *testing.T) {
	for in, want := range map[float64]float64{0: 1, 0.4: 1, 1: 1, 2.5: 2.5, 8: 8, 30: 8} {
		if got := clamp(in); got != want {
			t.Errorf("clamp(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestBounds(t *testing.T) {
	f := Factor(t)
	if got, want := Scale(t, 10*time.Millisecond), time.Duration(float64(10*time.Millisecond)*f); got != want {
		t.Errorf("Scale: %v, want %v", got, want)
	}
	if got, want := Plus(t, time.Second, 100*time.Millisecond), time.Second+time.Duration(float64(100*time.Millisecond)*f); got != want {
		t.Errorf("Plus: %v, want %v", got, want)
	}
	if got := Below(t, time.Second, 500*time.Millisecond); got >= 500*time.Millisecond {
		t.Errorf("Below: %v, not under its ceiling", got)
	}
	if got, want := Below(t, time.Millisecond, time.Hour), Scale(t, time.Millisecond); got != want {
		t.Errorf("Below under its ceiling: %v, want %v", got, want)
	}
	if d := Time(func() { time.Sleep(20 * time.Millisecond) }); d < 20*time.Millisecond {
		t.Errorf("Time of a 20ms sleep: %v", d)
	}
}

// TestCPUTime: the processor time leaves out the time the thread does not
// run, and counts the time it does.
func TestCPUTime(t *testing.T) {
	if d := CPUTime(t, func() { time.Sleep(50 * time.Millisecond) }); d > 10*time.Millisecond {
		t.Errorf("CPUTime of a 50ms sleep: %v", d)
	}
	var wall time.Duration
	cpu := CPUTime(t, func() {
		start := time.Now()
		acc := 0
		for time.Since(start) < 30*time.Millisecond {
			for i := range 1000 {
				acc += i
			}
		}
		sink += acc
		wall = time.Since(start)
	})
	// The loop runs on the processor all along, unless the machine takes
	// the processor from it.
	if cpu <= 0 || cpu > wall+time.Millisecond {
		t.Errorf("CPUTime of a loop of %v on the clock: %v", wall, cpu)
	}
	t.Logf("a loop of %v on the clock took %v of processor time", wall, cpu)
}

func TestLinear(t *testing.T) {
	ms := time.Millisecond
	for _, c := range []struct {
		name         string
		small, large []time.Duration
		floor        time.Duration
		backstop     time.Duration
		fail         string
		smallCalls   int
		largeCalls   int
	}{
		{name: "linear", small: []time.Duration{10 * ms}, large: []time.Duration{40 * ms}, smallCalls: 2, largeCalls: 1},
		{name: "at the limit", small: []time.Duration{10 * ms}, large: []time.Duration{100 * ms}, smallCalls: 2, largeCalls: 1},
		{name: "quadratic", small: []time.Duration{10 * ms}, large: []time.Duration{160 * ms}, fail: "16.00 times", smallCalls: 2 + attempts - 1, largeCalls: attempts},
		{name: "just over", small: []time.Duration{10 * ms}, large: []time.Duration{101 * ms}, fail: "10.10 times", smallCalls: 2 + attempts - 1, largeCalls: attempts},
		// One slow run of the larger size is measured again.
		{name: "a slow run", small: []time.Duration{10 * ms}, large: []time.Duration{200 * ms, 200 * ms, 95 * ms}, smallCalls: 4, largeCalls: 3},
		// The best of the smaller size is the one the ratio is taken over.
		{name: "a slow smaller run", small: []time.Duration{30 * ms, 10 * ms}, large: []time.Duration{150 * ms}, fail: "15.00 times", smallCalls: 2 + attempts - 1, largeCalls: attempts},
		// Below the floor the floor counts.
		{name: "under the floor", small: []time.Duration{10 * time.Microsecond}, large: []time.Duration{9 * ms}, smallCalls: 2, largeCalls: 1},
		{name: "under a set floor", small: []time.Duration{10 * time.Microsecond}, large: []time.Duration{9 * ms}, floor: 100 * time.Microsecond, fail: "90.00 times", smallCalls: 2 + attempts - 1, largeCalls: attempts},
		{name: "backstop", small: []time.Duration{10 * time.Second}, large: []time.Duration{40 * time.Second}, backstop: time.Second, fail: "over the backstop", smallCalls: 2, largeCalls: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &recorder{TB: t}
			var smallCalls, largeCalls int
			Linear(r, Sizes{Small: fixed(&smallCalls, c.small...), Large: fixed(&largeCalls, c.large...), Floor: c.floor, Backstop: c.backstop})
			switch {
			case c.fail == "" && len(r.errs) != 0:
				t.Errorf("failed: %q", r.errs)
			case c.fail != "" && (len(r.errs) != 1 || !strings.Contains(r.errs[0], c.fail)):
				t.Errorf("errors %q, want one that says %q", r.errs, c.fail)
			}
			if smallCalls != c.smallCalls || largeCalls != c.largeCalls {
				t.Errorf("%d runs of the smaller size and %d of the larger, want %d and %d", smallCalls, largeCalls, c.smallCalls, c.largeCalls)
			}
		})
	}
}

var sink int

// TestLinearOnRealWork times work that is linear and work that is
// quadratic in its size.
func TestLinearOnRealWork(t *testing.T) {
	const n = 3000
	linear := func(size int) func() time.Duration {
		data := make([]int, size*1000)
		return func() time.Duration {
			return CPUTime(t, func() {
				acc := 0
				for _, v := range data {
					acc += v
				}
				sink += acc
			})
		}
	}
	quadratic := func(size int) func() time.Duration {
		return func() time.Duration {
			return CPUTime(t, func() {
				acc := 0
				for i := range size {
					for j := range size {
						acc += i ^ j
					}
				}
				sink += acc
			})
		}
	}
	r := &recorder{TB: t}
	Linear(r, Sizes{Small: linear(n), Large: linear(4 * n)})
	if len(r.errs) != 0 {
		t.Errorf("linear work failed: %q", r.errs)
	}
	r = &recorder{TB: t}
	Linear(r, Sizes{Small: quadratic(n), Large: quadratic(4 * n)})
	if len(r.errs) != 1 {
		t.Errorf("quadratic work: errors %q, want one", r.errs)
	}
}
