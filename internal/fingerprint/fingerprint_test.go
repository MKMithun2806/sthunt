package fingerprint

import "testing"

func TestSecurityHeadersCaseInsensitive(t *testing.T) {
	got := SecurityHeaders(map[string]string{
		"strict-transport-security": "max-age=1",
		"Content-Security-Policy":   "default-src 'self'",
	})
	if !got.HSTS || !got.CSP {
		t.Fatalf("expected HSTS and CSP to be detected: %#v", got)
	}
}

func TestCDNHeaderDetection(t *testing.T) {
	got := CDN(map[string]string{"CF-Ray": "abc"}, nil)
	if !got.Detected || got.Name != "Cloudflare" {
		t.Fatalf("unexpected CDN detection: %#v", got)
	}
}
