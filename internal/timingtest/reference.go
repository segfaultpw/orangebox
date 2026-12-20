package timingtest

import (
	"runtime"
	"slices"
	"time"
)

const (
	referenceBytes  = 1 << 20
	referenceRounds = 8
	referenceRuns   = 5
)

// measureReference is the median time of referenceRuns runs of the
// reference workload. The median, not the best: a busy machine is meant to
// show as a slower one.
func measureReference() time.Duration {
	buf := referenceBuffer()
	var took []time.Duration
	for range referenceRuns {
		start := time.Now()
		// KeepAlive keeps the compiler from dropping work whose result is
		// not used.
		runtime.KeepAlive(referenceWork(buf, referenceRounds))
		took = append(took, time.Since(start))
	}
	slices.Sort(took)
	return took[len(took)/2]
}

// referenceBuffer is the input of the reference workload.
func referenceBuffer() []byte {
	buf := make([]byte, referenceBytes)
	var b byte
	for i := range buf {
		b = b*131 + 7
		buf[i] = b
	}
	return buf
}

// referenceWork is FNV-1a over buf, rounds times: a dependent chain of
// multiplications over memory read in order, in plain Go so that no
// machine runs it with instructions another lacks.
//
// The race detector would slow it down several times over, which Factor
// must not count: the tests that run under it widen their bounds for it
// themselves, and the processes some of them time do not run under it.
//
//go:norace
func referenceWork(buf []byte, rounds int) uint64 {
	h := uint64(14695981039346656037)
	for range rounds {
		for _, b := range buf {
			h ^= uint64(b)
			h *= 1099511628211
		}
	}
	return h
}
