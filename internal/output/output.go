package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mithun/sthunt/internal/report"
)

type Options struct {
	JSON bool
	Path string
}

func Write(rep *report.Report, opts Options, stdout io.Writer) error {
	var data []byte
	var err error
	if opts.JSON || opts.Path != "" && strings.HasSuffix(strings.ToLower(opts.Path), ".json") {
		data, err = json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
	} else {
		data = []byte(RenderHuman(rep))
	}
	if opts.Path != "" {
		return os.WriteFile(opts.Path, data, 0o644)
	}
	_, err = stdout.Write(data)
	return err
}

func RenderHuman(r *report.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Target: %s\n\n", r.Target)
	if len(r.ResolvedIPs) > 0 {
		b.WriteString("Resolved IPs:\n")
		for _, ip := range r.ResolvedIPs {
			fmt.Fprintf(&b, "- %s\n", ip)
		}
		b.WriteString("\n")
	}
	renderHTTP(&b, "HTTP", r.HTTPStatus)
	renderHTTP(&b, "HTTPS", r.HTTPSStatus)
	fmt.Fprintf(&b, "TLS:\n- Reachable: %t\n- Valid certificate: %t\n", r.TLSInfo.Reachable, r.TLSInfo.Valid)
	if r.TLSInfo.Issuer != "" {
		fmt.Fprintf(&b, "- Issuer: %s\n", r.TLSInfo.Issuer)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "Server:\n- Server: %s\n\n", valueOrUnknown(r.ServerInfo.Server))
	fmt.Fprintf(&b, "CDN:\n- Detected: %t", r.CDNInfo.Detected)
	if r.CDNInfo.Name != "" {
		fmt.Fprintf(&b, " (%s)", r.CDNInfo.Name)
	}
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "WAF:\n- Header-based detection: %t", r.WAFInfo.Detected)
	if r.WAFInfo.Name != "" {
		fmt.Fprintf(&b, " (%s)", r.WAFInfo.Name)
	}
	b.WriteString("\n\n")
	b.WriteString("Security Headers:\n")
	addHeader(&b, "HSTS", r.SecurityHeaders.HSTS)
	addHeader(&b, "CSP", r.SecurityHeaders.CSP)
	addHeader(&b, "X-Frame-Options", r.SecurityHeaders.XFrameOptions)
	addHeader(&b, "X-Content-Type-Options", r.SecurityHeaders.XContentTypeOpts)
	addHeader(&b, "Referrer-Policy", r.SecurityHeaders.ReferrerPolicy)
	addHeader(&b, "Permissions-Policy", r.SecurityHeaders.PermissionsPolicy)
	b.WriteString("\n")
	if r.ProxySummary.Skipped {
		b.WriteString("Proxy Status:\n- Skipped (--no-proxy)\n\n")
	} else {
		fmt.Fprintf(&b, "Proxy Status:\n- Loaded %d proxies\n- %d valid\n", r.ProxySummary.Loaded, r.ProxySummary.Valid)
		if r.ProxySummary.ExportedTo != "" {
			fmt.Fprintf(&b, "- Exported to %s\n", r.ProxySummary.ExportedTo)
		}
		b.WriteString("\n")
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(&b, "Warning: %s\n", w)
	}
	for _, e := range append(r.Errors, r.ProxySummary.Errors...) {
		fmt.Fprintf(&b, "Error: %s\n", e)
	}
	return b.String()
}

func renderHTTP(b *strings.Builder, title string, s report.HTTPStatus) {
	fmt.Fprintf(b, "%s:\n- Reachable: %t\n", title, s.Reachable)
	if s.StatusCode != 0 {
		fmt.Fprintf(b, "- Status: %d\n", s.StatusCode)
	}
	if s.HTTPVersion != "" {
		fmt.Fprintf(b, "- Version: %s\n", s.HTTPVersion)
	}
	if len(s.Redirects) > 0 {
		fmt.Fprintf(b, "- Redirects: %d\n", len(s.Redirects))
	}
	b.WriteString("\n")
}

func addHeader(b *strings.Builder, name string, present bool) {
	status := "missing"
	if present {
		status = "present"
	}
	fmt.Fprintf(b, "- %s: %s\n", name, status)
}

func valueOrUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}
