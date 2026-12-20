// Package timingtest keeps the wall-clock bounds of tests meaningful on
// machines slower or busier than the one they were written on, the CI
// runner among them, without letting a real regression pass.
//
// Two kinds of bound are served. A test of linearity compares the same
// work at two sizes, the larger four times the smaller, with Linear: the
// ratio of the two timings does not depend on the machine, and taken in
// processor time with CPUTime it does not depend on the machine's load
// either. A test of an absolute budget scales its bound with Scale, by
// Factor, which compares a fixed reference workload timed in this process
// with the time it took on the reference machine.
package timingtest

import (
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// MaxFactor bounds Factor: past it a machine is too slow or too busy
	// for a timing bound to say anything, and a wider one would let a
	// regression through.
	MaxFactor = 8.0
	// MaxRatio is the most the larger size of Linear may take over the
	// smaller, which is a quarter of it. Linear work gives 4, and on the
	// reference machine the linear shapes of the tests gave up to 5.9:
	// work of n log n, and caches that hold the smaller input and not the
	// larger. A machine with smaller caches gives more. Quadratic work
	// gives 16.
	MaxRatio = 10.0
	// DefaultFloor is the Floor of Sizes that sets none.
	DefaultFloor = time.Millisecond
	// attempts is how many times Linear measures both sizes before it
	// takes a ratio over MaxRatio as the work's own.
	attempts = 4
)

// referenceTime is the median time of the reference workload on the
// reference machine, an AMD Ryzen 9 9950X3D, idle, measured by
// TestReferenceTime with -v. The reference machine is the one the
// absolute bounds of the tests were chosen on.
const referenceTime = 6 * time.Millisecond

var calibration struct {
	once   sync.Once
	took   time.Duration
	factor float64
}

// Factor is how many times slower than the reference machine this process
// runs the reference workload, clamped to [1, MaxFactor]. It is measured
// once, at its first use, and logged to tb at every use.
func Factor(tb testing.TB) float64 {
	tb.Helper()
	calibration.once.Do(func() {
		calibration.took = measureReference()
		calibration.factor = clamp(float64(calibration.took) / float64(referenceTime))
	})
	tb.Logf("timing factor %.2f: the reference workload took %v here and %v on the reference machine", calibration.factor, calibration.took, referenceTime)
	return calibration.factor
}

func clamp(f float64) float64 {
	return min(max(f, 1), MaxFactor)
}

// Scale is the bound d, chosen on the reference machine, for this one.
func Scale(tb testing.TB, d time.Duration) time.Duration {
	tb.Helper()
	return time.Duration(float64(d) * Factor(tb))
}

// Plus is a bound of limit, a time the code under test keeps to by
// itself, and slack, the time it may take to notice and return: only the
// slack depends on the machine.
func Plus(tb testing.TB, limit, slack time.Duration) time.Duration {
	tb.Helper()
	return limit + Scale(tb, slack)
}

// Below is Scale(d), but never ceiling or more: ceiling is a time the test
// must stay under to tell the work it measures from a failure, such as a
// timeout of the code under test or a delay the test injects.
func Below(tb testing.TB, d, ceiling time.Duration) time.Duration {
	tb.Helper()
	return min(Scale(tb, d), ceiling-1)
}

// Time is how long f takes, after a collection that keeps the garbage of
// earlier work out of the measurement.
func Time(f func()) time.Duration {
	runtime.GC()
	start := time.Now()
	f()
	return time.Since(start)
}

// CPUTime is the processor time the thread that runs f spends on it, after
// a collection as Time makes. Unlike the time on the clock it leaves out
// the time other processes of a busy machine hold the processor, which
// falls on a run longer than the scheduler's time slice and not on a
// shorter one, and so would make a larger size look slower than it is.
// It also leaves out what f has other goroutines do, so f must do all its
// work on the goroutine that calls it.
func CPUTime(tb testing.TB, f func()) time.Duration {
	tb.Helper()
	runtime.GC()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	start := threadTime(tb)
	f()
	return threadTime(tb) - start
}

func threadTime(tb testing.TB) time.Duration {
	tb.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts); err != nil {
		tb.Fatalf("read the processor time of the thread: %v", err)
	}
	return time.Duration(ts.Nano())
}

// Sizes is the work of a test of linearity.
type Sizes struct {
	// Small and Large each run the work once and return the time of the
	// part to measure, best taken with CPUTime: Small at a size, Large at
	// four times that size. Each must set up its own state, and is called
	// several times.
	Small, Large func() time.Duration
	// Floor is the least time of the smaller size the ratio is taken
	// over: below it the clock and the scheduler decide a timing more than
	// the work does. A quadratic regression shows as a larger size taking
	// over MaxRatio times this. Zero is DefaultFloor.
	Floor time.Duration
	// Backstop bounds the time of the larger size, after Scale. It only
	// catches work that is slow at both sizes, so it is loose.
	Backstop time.Duration
}

// Linear fails tb when the larger size of s takes more than MaxRatio times
// the smaller one, or more than its Backstop. Each size is timed at its
// best of the runs made: a ratio over MaxRatio is measured again, up to
// attempts times, so that a run slowed by the scheduler or a collection
// does not fail the test, while work that grows faster than linearly does
// at every attempt.
func Linear(tb testing.TB, s Sizes) {
	tb.Helper()
	floor := s.Floor
	if floor <= 0 {
		floor = DefaultFloor
	}
	// The larger size runs first, so that work done once, such as the
	// compiling of a pattern, raises a ratio that is measured again, not
	// lowers one that passes.
	large := s.Large()
	small := min(s.Small(), s.Small())
	ratio := func() float64 { return float64(large) / float64(max(small, floor)) }
	n := 1
	for ; ratio() > MaxRatio && n < attempts; n++ {
		small = min(small, s.Small())
		large = min(large, s.Large())
	}
	tb.Logf("best of %d: %v at the smaller size, %v at four times it, ratio %.2f (at most %.1f, floor %v)", n, small, large, ratio(), MaxRatio, floor)
	if r := ratio(); r > MaxRatio {
		tb.Errorf("four times the size took %.2f times as long, %v against %v, at the best of %d runs; linear work takes about 4 times, at most %.1f", r, large, small, n, MaxRatio)
	}
	if s.Backstop > 0 {
		if bound := Scale(tb, s.Backstop); large > bound {
			tb.Errorf("the larger size took %v, over the backstop of %v", large, bound)
		}
	}
}
