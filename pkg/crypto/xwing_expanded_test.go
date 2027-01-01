package crypto

import (
	"bytes"
	"sync"
	"testing"
)

// The held expanded key must agree with the seed-only path, also when shared between goroutines
// (a static server key is), and must stop working once zeroized.
func TestXWingKeyPairDecapsulate(t *testing.T) {
	kp, err := GenerateXWingKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ct, want, err := XWingEncapsulate(kp.PublicKeyBytes())
	if err != nil {
		t.Fatal(err)
	}
	fromSeed, err := XWingDecapsulate(kp.SeedBytes(), ct)
	if err != nil || !bytes.Equal(fromSeed, want) {
		t.Fatalf("seed path disagrees: %v", err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := kp.Decapsulate(ct)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("held key disagrees: %v", err)
			}
		}()
	}
	wg.Wait()
	if _, err := kp.Decapsulate(ct[:1]); err == nil {
		t.Fatal("short ciphertext accepted")
	}
	kp.Zeroize()
	if _, err := kp.Decapsulate(ct); err == nil {
		t.Fatal("decapsulated after Zeroize")
	}
}

func BenchmarkXWingSuiteDecapsulate(b *testing.B) {
	kp, _ := GenerateXWingKeyPair()
	ct, _, _ := XWingEncapsulate(kp.PublicKeyBytes())
	b.ReportAllocs()
	for b.Loop() {
		if _, err := kp.Decapsulate(ct); err != nil {
			b.Fatal(err)
		}
	}
}
