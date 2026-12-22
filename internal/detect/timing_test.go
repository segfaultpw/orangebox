package detect

import (
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/timingtest"
)

// linearTo is timingtest.Linear on run at a quarter of size and at size:
// run builds its input for the size it is given, and returns the time of
// the work to measure, taken with timingtest.CPUTime so that the load of
// the machine does not count. bound is the time the work took at most at
// size on the reference machine, the bound the test had before it
// compared sizes; it stays, four times as wide, as the backstop.
func linearTo(t *testing.T, size int, bound time.Duration, run func(size int) time.Duration) {
	t.Helper()
	timingtest.Linear(t, timingtest.Sizes{
		Small:    func() time.Duration { return run(size / 4) },
		Large:    func() time.Duration { return run(size) },
		Backstop: 4 * bound,
	})
}

// within runs run at size and fails t when the time it returns is over
// bound, scaled for this machine by timingtest.Scale, in each of three
// runs: a machine that is busy for a moment slows one of them. It is for work
// whose cost grows faster than its size up to a cap, such as the depth of
// nesting the parser takes: there only the time at the size applies.
func within(t *testing.T, size int, bound time.Duration, run func(size int) time.Duration) {
	t.Helper()
	took, limit := run(size), timingtest.Scale(t, bound)
	for n := 1; took > limit && n < 3; n++ {
		took = min(took, run(size))
	}
	if took > limit {
		t.Errorf("took %v at the best of three runs, bound %v", took, limit)
	}
}

// raceBound is bound, chosen without the race detector, under it: the
// detector runs this package about ten times slower.
func raceBound(bound time.Duration) time.Duration {
	if raceEnabled {
		return 10 * bound
	}
	return bound
}
