package httpcheck

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/mithun/sthunt/internal/report"
)

func Probe(ctx context.Context, scheme, host string) report.HTTPStatus {
	result := report.HTTPStatus{Scheme: scheme}
	u := url.URL{Scheme: scheme, Host: host, Path: "/"}
	var redirects []string
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			redirects = append(redirects, req.URL.String())
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.String(), nil)
	if err != nil {
		result.Errors = append(result.Errors, err.Error())
		return result
	}
	req.Header.Set("User-Agent", "sthunt/0.1 safe-recon")
	resp, err := client.Do(req)
	if err != nil {
		req, _ = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		req.Header.Set("User-Agent", "sthunt/0.1 safe-recon")
		resp, err = client.Do(req)
	}
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("%s probe: %v", scheme, err))
		return result
	}
	defer resp.Body.Close()
	result.Reachable = true
	result.StatusCode = resp.StatusCode
	result.FinalURL = resp.Request.URL.String()
	result.Redirects = redirects
	result.HTTPVersion = resp.Proto
	result.Headers = map[string]string{}
	for k, values := range resp.Header {
		if len(values) > 0 {
			result.Headers[k] = values[0]
		}
	}
	return result
}
