package report

import "time"

type Report struct {
	Target          string          `json:"target"`
	ResolvedIPs     []string        `json:"resolved_ips"`
	ReverseDNS      []string        `json:"reverse_dns,omitempty"`
	HTTPStatus      HTTPStatus      `json:"http_status"`
	HTTPSStatus     HTTPStatus      `json:"https_status"`
	TLSInfo         TLSInfo         `json:"tls_info"`
	ServerInfo      ServerInfo      `json:"server_info"`
	CDNInfo         DetectionInfo   `json:"cdn_info"`
	WAFInfo         DetectionInfo   `json:"waf_info"`
	IDSInfo         DetectionInfo   `json:"ids_ips_info"`
	SecurityHeaders SecurityHeaders `json:"security_headers"`
	ProxySummary    ProxySummary    `json:"proxy_summary"`
	Warnings        []string        `json:"warnings,omitempty"`
	Errors          []string        `json:"errors,omitempty"`
	GeneratedAt     time.Time       `json:"generated_at"`
}

func New(target string) *Report {
	return &Report{Target: target, GeneratedAt: time.Now().UTC()}
}

type HTTPStatus struct {
	Scheme      string            `json:"scheme"`
	Reachable   bool              `json:"reachable"`
	StatusCode  int               `json:"status_code,omitempty"`
	FinalURL    string            `json:"final_url,omitempty"`
	Redirects   []string          `json:"redirects,omitempty"`
	HTTPVersion string            `json:"http_version,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Errors      []string          `json:"errors,omitempty"`
}

type TLSInfo struct {
	Reachable  bool      `json:"reachable"`
	Valid      bool      `json:"valid"`
	Issuer     string    `json:"issuer,omitempty"`
	Subject    string    `json:"subject,omitempty"`
	DNSNames   []string  `json:"dns_names,omitempty"`
	NotBefore  time.Time `json:"not_before,omitempty"`
	NotAfter   time.Time `json:"not_after,omitempty"`
	TLSVersion string    `json:"tls_version,omitempty"`
	Errors     []string  `json:"errors,omitempty"`
}

type ServerInfo struct {
	Server    string   `json:"server,omitempty"`
	Via       string   `json:"via,omitempty"`
	PoweredBy string   `json:"powered_by,omitempty"`
	Evidence  []string `json:"evidence,omitempty"`
}

type DetectionInfo struct {
	Detected bool     `json:"detected"`
	Name     string   `json:"name,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

type SecurityHeaders struct {
	HSTS              bool `json:"hsts"`
	CSP               bool `json:"csp"`
	XFrameOptions     bool `json:"x_frame_options"`
	XContentTypeOpts  bool `json:"x_content_type_options"`
	ReferrerPolicy    bool `json:"referrer_policy"`
	PermissionsPolicy bool `json:"permissions_policy"`
}

type ProxySummary struct {
	Skipped    bool     `json:"skipped,omitempty"`
	Loaded     int      `json:"loaded"`
	Valid      int      `json:"valid"`
	ExportedTo string   `json:"exported_to,omitempty"`
	Errors     []string `json:"errors,omitempty"`
}
