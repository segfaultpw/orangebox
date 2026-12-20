package leaktest

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/seal"
)

func TestFindsEveryForm(t *testing.T) {
	var root seal.Key
	for i := range root {
		root[i] = byte(i*7 + 3)
	}
	secrets := Of("test", root)
	if len(secrets) != 2 || secrets[0].Key != root || secrets[1].Key != seal.TagKey(root) {
		t.Fatalf("secrets %+v", secrets)
	}
	for form, needle := range forms(root) {
		data := append(append([]byte("before "), needle...), " after"...)
		found := In("a buffer", data, secrets...)
		if len(found) == 0 || !strings.Contains(strings.Join(found, "\n"), "the test root key is in a buffer") {
			t.Errorf("the %s form was not found: %v", form, found)
		}
	}
	tagKey := seal.TagKey(root)
	if found := In("a buffer", []byte(hex.EncodeToString(tagKey[:])), secrets...); len(found) != 1 || found[0] != "the test tag key is in a buffer (hex)" {
		t.Fatalf("the tag key in hex: %v", found)
	}
	// What may be on disk is not reported: the seal start state, a chain
	// tag, another key.
	start := seal.Start(root)
	allowed := append([]byte(seal.ChainTag(tagKey, 0)), start[:]...)
	if found := In("a buffer", allowed, secrets...); len(found) != 0 {
		t.Fatalf("found %v in what may be written", found)
	}

	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "clean"), allowed, 0o600); err != nil {
		t.Fatal(err)
	}
	if found, err := InDir(dir, secrets...); err != nil || len(found) != 0 {
		t.Fatalf("a clean directory: %v %v", found, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "leak"), []byte(seal.EncodeRoot(root, 7)), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := InDir(dir, secrets...)
	if err != nil || len(found) == 0 || !strings.Contains(found[0], filepath.Join("sub", "leak")) {
		t.Fatalf("a recovery code in a file: %v %v", found, err)
	}
}
