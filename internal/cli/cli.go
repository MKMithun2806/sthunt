package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	dnscheck "github.com/mithun/sthunt/internal/dns"
	"github.com/mithun/sthunt/internal/fingerprint"
	"github.com/mithun/sthunt/internal/httpcheck"
	"github.com/mithun/sthunt/internal/output"
	"github.com/mithun/sthunt/internal/proxy"
	"github.com/mithun/sthunt/internal/proxychecker"
	"github.com/mithun/sthunt/internal/report"
	"github.com/mithun/sthunt/internal/tlscheck"
)

const Version = "0.1.0"

type config struct {
	proxyFile string
	proxyOnly bool
	noProxy   bool
	output    string
	json      bool
	timeout   time.Duration
	threads   int
	verbose   bool
	version   bool
}

func Run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	cfg, target, err := parse(args, stderr)
	if err != nil {
		return err
	}
	if cfg.version {
		fmt.Fprintf(stdout, "sthunt %s\n", Version)
		return nil
	}
	if cfg.threads < 1 {
		return errors.New("--threads must be at least 1")
	}
	if cfg.timeout <= 0 {
		return errors.New("--timeout must be greater than zero")
	}
	if !cfg.proxyOnly && strings.TrimSpace(target) == "" {
		return errors.New("target is required unless --proxy-only is set")
	}
	if cfg.proxyOnly && cfg.noProxy {
		return errors.New("--proxy-only and --no-proxy cannot be used together")
	}
	if target != "" && !validTarget(target) {
		return fmt.Errorf("invalid target %q: expected domain name or IP address", target)
	}

	runCtx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	rep := report.New(target)
	var proxySummary report.ProxySummary
	if !cfg.noProxy {
		proxySummary = runProxyWorkflow(runCtx, cfg)
		rep.ProxySummary = proxySummary
		if cfg.verbose {
			fmt.Fprintf(stderr, "proxy workflow: loaded=%d valid=%d exported=%s\n", proxySummary.Loaded, proxySummary.Valid, proxySummary.ExportedTo)
		}
	} else {
		rep.ProxySummary = report.ProxySummary{Skipped: true}
	}

	if cfg.proxyOnly {
		return output.Write(rep, output.Options{JSON: cfg.json, Path: cfg.output}, stdout)
	}

	rep.Warnings = append(rep.Warnings, "Only safe, non-invasive checks were performed. Active WAF/IDS/fail2ban probing and proxy-rotated target scanning are intentionally not implemented.")
	scan(runCtx, target, cfg, rep)
	return output.Write(rep, output.Options{JSON: cfg.json, Path: cfg.output}, stdout)
}

func parse(args []string, stderr io.Writer) (config, string, error) {
	cfg := config{timeout: 15 * time.Second, threads: 16}
	fs := flag.NewFlagSet("sthunt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.proxyFile, "proxy-file", "", "proxy file to load and validate")
	fs.StringVar(&cfg.proxyFile, "pf", "", "proxy file to load and validate")
	fs.BoolVar(&cfg.proxyOnly, "proxy-only", false, "generate/validate proxies, write proxy.txt, and exit")
	fs.BoolVar(&cfg.noProxy, "no-proxy", false, "skip proxy acquisition and scan directly")
	fs.StringVar(&cfg.output, "output", "", "write report to a file")
	fs.BoolVar(&cfg.json, "json", false, "emit JSON output")
	fs.DurationVar(&cfg.timeout, "timeout", cfg.timeout, "overall timeout, for example 10s or 1m")
	fs.IntVar(&cfg.threads, "threads", cfg.threads, "worker count for proxy validation")
	fs.BoolVar(&cfg.verbose, "verbose", false, "print diagnostic progress to stderr")
	fs.BoolVar(&cfg.version, "version", false, "print version")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: sthunt [target] [flags]")
		fmt.Fprintln(stderr, "\nExamples:")
		fmt.Fprintln(stderr, "  sthunt example.com")
		fmt.Fprintln(stderr, "  sthunt example.com --proxy-file proxies.txt")
		fmt.Fprintln(stderr, "  sthunt --proxy-only")
		fmt.Fprintln(stderr, "\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return cfg, "", err
	}
	target := ""
	if fs.NArg() > 0 {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if fs.NArg() > 1 {
		return cfg, target, errors.New("only one target may be provided")
	}
	return cfg, target, nil
}

func validTarget(target string) bool {
	if net.ParseIP(target) != nil {
		return true
	}
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		return err == nil && u.Hostname() != ""
	}
	labels := strings.Split(target, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, r := range l {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func runProxyWorkflow(ctx context.Context, cfg config) report.ProxySummary {
	summary := report.ProxySummary{}
	var candidates []string
	if cfg.proxyFile != "" {
		loaded, err := proxy.LoadFile(cfg.proxyFile)
		if err != nil {
			summary.Errors = append(summary.Errors, err.Error())
		}
		candidates = append(candidates, loaded...)
	}
	if cfg.proxyFile == "" || cfg.proxyOnly {
		runner := proxychecker.New("proxy-scraper-checker")
		found, err := runner.Run(ctx)
		if err != nil {
			summary.Errors = append(summary.Errors, err.Error())
		}
		candidates = append(candidates, found...)
	}
	summary.Loaded = len(candidates)
	valid := proxy.Deduplicate(proxy.FilterValid(candidates))
	summary.Valid = len(valid)
	if err := proxy.WriteFile("proxy.txt", valid); err != nil {
		summary.Errors = append(summary.Errors, err.Error())
	} else {
		summary.ExportedTo = "proxy.txt"
	}
	return summary
}

func scan(ctx context.Context, target string, cfg config, rep *report.Report) {
	host := normalizeHost(target)
	dnsResult := dnscheck.Resolve(ctx, host)
	rep.ResolvedIPs = dnsResult.IPs
	rep.ReverseDNS = dnsResult.Reverse
	rep.Errors = append(rep.Errors, dnsResult.Errors...)

	httpResult := httpcheck.Probe(ctx, "http", host)
	httpsResult := httpcheck.Probe(ctx, "https", host)
	rep.HTTPStatus = httpResult
	rep.HTTPSStatus = httpsResult
	rep.Errors = append(rep.Errors, httpResult.Errors...)
	rep.Errors = append(rep.Errors, httpsResult.Errors...)

	rep.TLSInfo = tlscheck.Inspect(ctx, host)
	rep.Errors = append(rep.Errors, rep.TLSInfo.Errors...)

	bestHeaders := httpsResult.Headers
	if len(bestHeaders) == 0 {
		bestHeaders = httpResult.Headers
	}
	rep.SecurityHeaders = fingerprint.SecurityHeaders(bestHeaders)
	rep.ServerInfo = fingerprint.Server(bestHeaders)
	rep.CDNInfo = fingerprint.CDN(bestHeaders, dnsResult.CNames)
	rep.WAFInfo = fingerprint.WAF(bestHeaders)
	rep.IDSInfo = report.DetectionInfo{Detected: false, Evidence: []string{"No active IDS/IPS probing performed"}}
	_ = cfg
}

func normalizeHost(target string) string {
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return strings.Trim(target, " /")
}
