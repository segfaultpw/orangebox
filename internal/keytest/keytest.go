// Package keytest gives tests the root keys of a log as their owner holds
// them: each with the ordinal of its chain.
package keytest

import (
	"maps"
	"slices"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

// Held returns keys as the roots their owner would hold for the log in dir,
// in the order given. A key's chain is the one whose tag in the log's
// segment headers and rekey entries it reproduces, and chain 0 when it
// reproduces none, as the key of another log does.
//
// That is the ordinal a root computes for itself, which verify must not
// rely on. A test of what verify makes of a root held for another chain
// than the log says builds its roots by hand.
func Held(dir string, keys ...seal.Key) []seal.Root {
	// A log of many rekeys lists every earlier chain in each header: the
	// tags are kept once for each ordinal.
	tags := map[uint64]map[string]bool{}
	add := func(refs ...store.ChainRef) {
		for _, ref := range refs {
			if tags[ref.Ordinal] == nil {
				tags[ref.Ordinal] = map[string]bool{}
			}
			tags[ref.Ordinal][ref.Tag] = true
		}
	}
	for rec, err := range store.Read(dir) {
		if err != nil {
			continue
		}
		switch rec.Body.Kind {
		case entry.KindSegmentHeader:
			if h, err := store.ParseSegmentHeader(rec.Body.Data); err == nil {
				if h.Chain != nil {
					add(*h.Chain)
				}
				add(h.Earlier...)
			}
		case entry.KindRekey:
			if d, err := store.ParseRekey(rec.Body.Data); err == nil && d.Chain != nil {
				add(*d.Chain)
			}
		}
	}
	ordinals := slices.Sorted(maps.Keys(tags))
	out := make([]seal.Root, len(keys))
	for i, k := range keys {
		out[i].Key = k
		for _, ordinal := range ordinals {
			if tags[ordinal][store.ChainTag(k, ordinal)] {
				out[i].Chain = uint32(ordinal) //nolint:gosec // test logs have few chains
				break
			}
		}
	}
	return out
}

// Codes are the recovery codes of Held.
func Codes(dir string, keys ...seal.Key) []string {
	out := make([]string, len(keys))
	for i, r := range Held(dir, keys...) {
		out[i] = seal.EncodeRoot(r.Key, r.Chain)
	}
	return out
}
