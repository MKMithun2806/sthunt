package cli

import "testing"

func TestValidTarget(t *testing.T) {
	for _, target := range []string{"example.com", "sub.example.co.uk", "127.0.0.1", "https://example.com/path"} {
		if !validTarget(target) {
			t.Fatalf("expected %s to be valid", target)
		}
	}
	for _, target := range []string{"localhost", "-bad.example", "bad..example", "bad_example.com"} {
		if validTarget(target) {
			t.Fatalf("expected %s to be invalid", target)
		}
	}
}
