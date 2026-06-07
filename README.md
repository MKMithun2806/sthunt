# sthunt

`sthunt` is a fast Go CLI for authorized, lightweight reconnaissance against systems you own or have explicit permission to assess.

It integrates with [`monosans/proxy-scraper-checker`](https://github.com/monosans/proxy-scraper-checker) as the proxy acquisition source, validates and deduplicates proxy entries, writes the final list to `proxy.txt`, and can run safe target fingerprinting when scanning is enabled.

## Safety scope

`sthunt` performs non-invasive checks only:

- DNS and reverse DNS lookup
- HTTP and HTTPS reachability
- Redirect observation
- TLS certificate metadata inspection
- HTTP protocol version detection
- Security header inspection
- Server banner, CDN, and WAF hints from passive headers/CNAMEs

It does not perform exploit checks, brute force, payload fuzzing, active IDS/IPS triggering, fail2ban lockout probing, or proxy-rotated target scanning.

## Requirements

- Go 1.22+
- `proxy-scraper-checker` available in `PATH` for proxy scraping, unless using `--no-proxy` or only validating `--proxy-file`

`proxy-scraper-checker` is executed as an external binary. By default `sthunt` runs it without arguments and parses proxies from stdout plus common generated output files such as `out/*.txt`, `out/*.json`, and local `*.txt` files. If your installation needs custom arguments, set:

```bash
export STHUNT_PROXY_CHECKER_ARGS="--your --proxy-checker --args"
```

## Build

```bash
go build -buildvcs=false -o sthunt ./cmd/sthunt
```

## Test

```bash
go test ./...
```

## Usage

```bash
sthunt example.com
sthunt example.com --proxy-file proxies.txt
sthunt example.com --no-proxy
sthunt --proxy-only
sthunt --proxy-only --proxy-file proxies.txt
sthunt example.com --json
sthunt example.com --output report.json
```

Flags:

```text
--proxy-file, -pf   proxy file to load and validate
--proxy-only        generate/validate proxies, write proxy.txt, and exit
--no-proxy          skip proxy acquisition entirely
--output            write report to a file
--json              emit JSON
--timeout           overall timeout, for example 10s or 1m
--threads           worker count reserved for proxy validation extensions
--verbose           print diagnostic progress to stderr
--version           print version
--help              print help
```

## Example terminal output

```text
Target: example.com

Resolved IPs:
- 93.184.216.34

HTTP:
- Reachable: true
- Status: 200
- Version: HTTP/1.1

HTTPS:
- Reachable: true
- Status: 200
- Version: HTTP/2.0

TLS:
- Reachable: true
- Valid certificate: true
- Issuer: CN=DigiCert TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US

Server:
- Server: nginx

CDN:
- Detected: true (Cloudflare)

WAF:
- Header-based detection: true (Cloudflare)

Security Headers:
- HSTS: present
- CSP: present
- X-Frame-Options: missing
- X-Content-Type-Options: present
- Referrer-Policy: present
- Permissions-Policy: missing

Proxy Status:
- Loaded 128 proxies
- 97 valid
- Exported to proxy.txt
```

## Example JSON output

```json
{
  "target": "example.com",
  "resolved_ips": ["93.184.216.34"],
  "http_status": {"scheme": "http", "reachable": true, "status_code": 200, "http_version": "HTTP/1.1"},
  "https_status": {"scheme": "https", "reachable": true, "status_code": 200, "http_version": "HTTP/2.0"},
  "tls_info": {"reachable": true, "valid": true, "issuer": "CN=Example CA"},
  "server_info": {"server": "nginx"},
  "cdn_info": {"detected": true, "name": "Cloudflare", "evidence": ["cf-ray"]},
  "waf_info": {"detected": true, "name": "Cloudflare", "evidence": ["cf-ray"]},
  "ids_ips_info": {"detected": false, "evidence": ["No active IDS/IPS probing performed"]},
  "security_headers": {"hsts": true, "csp": true, "x_frame_options": false, "x_content_type_options": true, "referrer_policy": true, "permissions_policy": false},
  "proxy_summary": {"loaded": 128, "valid": 97, "exported_to": "proxy.txt"},
  "warnings": ["Only safe, non-invasive checks were performed. Active WAF/IDS/fail2ban probing and proxy-rotated target scanning are intentionally not implemented."]
}
```

## Docker

```bash
docker build -t sthunt .
docker run --rm sthunt --version
```

For proxy scraping inside the container, provide a base image or mounted binary that includes `proxy-scraper-checker`.
