// Package leaktest looks for key material where it must not be: in the
// files of a directory or in what a program wrote. It is for tests.
package leaktest

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/segfaultpw/orangebox/internal/seal"
)

// Secret is a key that must not be found, under the name a finding of it
// is reported with.
type Secret struct {
	Name string
	Key  seal.Key
}

// Of returns the two keys that exist only in the memory of orangebox init,
// rekey and verify: the root key and the tag key derived from it.
func Of(name string, root seal.Key) []Secret {
	return []Secret{{name + " root key", root}, {name + " tag key", seal.TagKey(root)}}
}

// forms are the ways the 32 bytes of k could be written down: raw, in hex,
// in base32 as the recovery code spells it and as the standard alphabet
// does, and in base64, each in the cases and with or without the padding
// and the separators a writer might choose.
func forms(k seal.Key) map[string][]byte {
	code := seal.EncodeRoot(k)
	plain := strings.ReplaceAll(strings.TrimPrefix(code, "obx1-"), "-", "")
	std := base32.StdEncoding.EncodeToString(k[:])
	out := map[string][]byte{
		"raw":                       k[:],
		"hex":                       []byte(hex.EncodeToString(k[:])),
		"upper-case hex":            []byte(strings.ToUpper(hex.EncodeToString(k[:]))),
		"recovery code":             []byte(code),
		"recovery code, lower case": []byte(strings.ToLower(code)),
		"recovery code, no dashes":  []byte(plain),
		"base32":                    []byte(strings.TrimRight(std, "=")),
		"base32, lower case":        []byte(strings.ToLower(strings.TrimRight(std, "="))),
		"base64":                    []byte(base64.RawStdEncoding.EncodeToString(k[:])),
		"url base64":                []byte(base64.RawURLEncoding.EncodeToString(k[:])),
	}
	// The recovery code ends in a checksum; the digits of the key alone
	// come first.
	if n := (len(k)*8 + 4) / 5; len(plain) > n {
		out["recovery code, key digits"] = []byte(plain[:n])
		out["recovery code, key digits, lower case"] = []byte(strings.ToLower(plain[:n]))
	}
	return out
}

// In returns one line for each form of one of the secrets found in data,
// which is described as where.
func In(where string, data []byte, secrets ...Secret) []string {
	var found []string
	for _, s := range secrets {
		for form, needle := range forms(s.Key) {
			if bytes.Contains(data, needle) {
				found = append(found, fmt.Sprintf("the %s is in %s (%s)", s.Name, where, form))
			}
		}
	}
	return found
}

// InDir is In over every regular file under dir.
func InDir(dir string, secrets ...Secret) ([]string, error) {
	var found []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path) //nolint:gosec // a test's own directory
		if err != nil {
			return err
		}
		found = append(found, In(path, data, secrets...)...)
		return nil
	})
	return found, err
}
