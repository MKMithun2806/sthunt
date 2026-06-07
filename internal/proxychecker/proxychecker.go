package proxychecker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var proxyPattern = regexp.MustCompile(`(?i)(?:https?|socks4|socks5)://[^\s"',\]\[{}()]+|(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}|[a-z0-9.-]+\.[a-z]{2,}:\d{1,5}`)

type Runner struct {
	Binary    string
	Args      []string
	OutputDir string
}

func New(binary string) Runner {
	return Runner{Binary: binary}
}

func (r Runner) Run(ctx context.Context) ([]string, error) {
	binary := r.Binary
	if binary == "" {
		binary = "proxy-scraper-checker"
	}
	if _, err := exec.LookPath(binary); err != nil {
		return nil, fmt.Errorf("proxy-scraper-checker not found in PATH; install it or pass --proxy-file: %w", err)
	}
	args := r.Args
	if len(args) == 0 {
		args = strings.Fields(os.Getenv("STHUNT_PROXY_CHECKER_ARGS"))
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	proxies := parseOutput(string(out))
	fileProxies, fileErr := loadGeneratedFiles(r.OutputDir)
	proxies = append(proxies, fileProxies...)
	if err != nil && len(proxies) == 0 {
		return nil, fmt.Errorf("proxy-scraper-checker failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if fileErr != nil && len(proxies) == 0 {
		return nil, fileErr
	}
	if len(proxies) == 0 {
		return nil, errors.New("proxy-scraper-checker produced no parseable proxies")
	}
	return proxies, nil
}

func parseOutput(raw string) []string {
	return proxyPattern.FindAllString(raw, -1)
}

func loadGeneratedFiles(outputDir string) ([]string, error) {
	if outputDir == "" {
		outputDir = "out"
	}
	patterns := []string{
		filepath.Join(outputDir, "*.txt"),
		filepath.Join(outputDir, "*.json"),
		"*.txt",
	}
	var out []string
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return out, err
		}
		for _, path := range matches {
			if filepath.Base(path) == "proxy.txt" {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			out = append(out, parseOutput(string(data))...)
		}
	}
	return out, nil
}
