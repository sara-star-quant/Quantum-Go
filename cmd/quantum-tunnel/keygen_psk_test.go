package main

import (
	"bytes"
	"encoding/hex"
	"io"
	"path/filepath"
	"testing"
)

// The file keygen writes must be one forward accepts, fresh each time, and never overwritten.
func TestKeygenPSK(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.hex"), filepath.Join(dir, "b.hex")
	for _, p := range []string{a, b} {
		if err := runKeygenPSK(p, false, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	first, err := readPSKFile(a) // also refuses a file that others can read
	if err != nil {
		t.Fatal(err)
	}
	second, err := readPSKFile(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 || bytes.Equal(first, second) {
		t.Fatalf("key of %d bytes, two equal: %v", len(first), bytes.Equal(first, second))
	}
	if err := runKeygenPSK(a, false, io.Discard); err == nil {
		t.Fatal("an existing key was overwritten")
	}
	var out bytes.Buffer
	if err := runKeygenPSK(a, true, &out); err != nil {
		t.Fatal(err)
	}
	fresh, err := readPSKFile(a)
	if err != nil || bytes.Equal(fresh, first) {
		t.Fatalf("--force kept the old key (err %v)", err)
	}
	if bytes.Contains(out.Bytes(), []byte(encodedPSK(fresh))) {
		t.Fatal("the key went to the terminal")
	}
}

func encodedPSK(k []byte) string { return hex.EncodeToString(k) }

func TestKeygenPSKRefusesIdentityFlags(t *testing.T) {
	for _, set := range []string{"out", "suite", "pub-from"} {
		if err := checkPSKFlags([]string{"psk", set}); err == nil {
			t.Errorf("--psk took --%s and ignored it", set)
		}
	}
	if err := checkPSKFlags([]string{"psk", "force"}); err != nil {
		t.Error(err)
	}
}
