package tlscheck

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/mithun/sthunt/internal/report"
)

func Inspect(ctx context.Context, host string) report.TLSInfo {
	var d net.Dialer
	conn, err := tls.DialWithDialer(&d, "tcp", net.JoinHostPort(host, "443"), &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		return report.TLSInfo{Errors: []string{"tls inspect: " + err.Error()}}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := ctx.Err(); err != nil {
		return report.TLSInfo{Errors: []string{err.Error()}}
	}
	state := conn.ConnectionState()
	info := report.TLSInfo{Reachable: true, Valid: true, TLSVersion: versionName(state.Version)}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		info.Issuer = cert.Issuer.String()
		info.Subject = cert.Subject.String()
		info.DNSNames = cert.DNSNames
		info.NotBefore = cert.NotBefore
		info.NotAfter = cert.NotAfter
		now := time.Now()
		info.Valid = now.After(cert.NotBefore) && now.Before(cert.NotAfter)
	}
	return info
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return "unknown"
	}
}
