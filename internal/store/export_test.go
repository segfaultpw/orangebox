package store

// SetRekeyStep and SetProcessUID give the external tests, which need the
// verify package and so cannot be in this one, the seams of this package.
func SetRekeyStep(fn func(step int) error) { rekeyStep = fn }

func SetProcessUID(fn func() int) { processUID = fn }
