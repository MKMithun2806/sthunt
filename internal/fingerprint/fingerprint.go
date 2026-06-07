package fingerprint

import (
	"strings"

	"github.com/mithun/sthunt/internal/report"
)

func SecurityHeaders(h map[string]string) report.SecurityHeaders {
	return report.SecurityHeaders{
		HSTS:              has(h, "Strict-Transport-Security"),
		CSP:               has(h, "Content-Security-Policy"),
		XFrameOptions:     has(h, "X-Frame-Options"),
		XContentTypeOpts:  has(h, "X-Content-Type-Options"),
		ReferrerPolicy:    has(h, "Referrer-Policy"),
		PermissionsPolicy: has(h, "Permissions-Policy"),
	}
}

func Server(h map[string]string) report.ServerInfo {
	return report.ServerInfo{
		Server:    get(h, "Server"),
		Via:       get(h, "Via"),
		PoweredBy: get(h, "X-Powered-By"),
		Evidence:  evidence(h, "Server", "Via", "X-Powered-By"),
	}
}

func CDN(h map[string]string, cnames []string) report.DetectionInfo {
	signals := map[string]string{
		"cf-ray": "Cloudflare", "cf-cache-status": "Cloudflare", "x-amz-cf-id": "Amazon CloudFront",
		"x-cache": "CDN/cache", "x-served-by": "Fastly", "x-akamai-transformed": "Akamai",
	}
	for k, name := range signals {
		if has(h, k) {
			return report.DetectionInfo{Detected: true, Name: name, Evidence: []string{k}}
		}
	}
	for _, c := range cnames {
		l := strings.ToLower(c)
		switch {
		case strings.Contains(l, "cloudflare"):
			return report.DetectionInfo{Detected: true, Name: "Cloudflare", Evidence: []string{c}}
		case strings.Contains(l, "cloudfront"):
			return report.DetectionInfo{Detected: true, Name: "Amazon CloudFront", Evidence: []string{c}}
		case strings.Contains(l, "akamai"):
			return report.DetectionInfo{Detected: true, Name: "Akamai", Evidence: []string{c}}
		case strings.Contains(l, "fastly"):
			return report.DetectionInfo{Detected: true, Name: "Fastly", Evidence: []string{c}}
		}
	}
	return report.DetectionInfo{}
}

func WAF(h map[string]string) report.DetectionInfo {
	signals := map[string]string{
		"cf-ray": "Cloudflare", "x-sucuri-id": "Sucuri", "x-sucuri-cache": "Sucuri",
		"x-waf-event-info": "Generic WAF", "x-akamai-request-id": "Akamai",
	}
	for k, name := range signals {
		if has(h, k) {
			return report.DetectionInfo{Detected: true, Name: name, Evidence: []string{k}}
		}
	}
	return report.DetectionInfo{}
}

func has(h map[string]string, key string) bool {
	_, ok := h[key]
	if ok {
		return true
	}
	key = strings.ToLower(key)
	for k := range h {
		if strings.ToLower(k) == key {
			return true
		}
	}
	return false
}

func get(h map[string]string, key string) string {
	for k, v := range h {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func evidence(h map[string]string, keys ...string) []string {
	var out []string
	for _, k := range keys {
		if v := get(h, k); v != "" {
			out = append(out, k+": "+v)
		}
	}
	return out
}
