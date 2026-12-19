//go:build race

package detect

// raceEnabled reports a -race build, which runs this package about ten
// times slower; timing tests widen their bounds by it.
const raceEnabled = true
