package proxy

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
)

func LoadFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("load proxy file %s: %w", path, err)
	}
	defer f.Close()

	var out []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := scanner.Err(); err != nil {
		return out, fmt.Errorf("read proxy file %s: %w", path, err)
	}
	return out, nil
}

func WriteFile(path string, proxies []string) error {
	data := strings.Join(proxies, "\n")
	if len(proxies) > 0 {
		data += "\n"
	}
	return os.WriteFile(path, []byte(data), 0o644)
}

func FilterValid(in []string) []string {
	out := make([]string, 0, len(in))
	for _, p := range in {
		p = strings.TrimSpace(p)
		if IsValid(p) {
			out = append(out, normalize(p))
		}
	}
	return out
}

func Deduplicate(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, p := range in {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func IsValid(raw string) bool {
	raw = normalize(raw)
	if raw == "" {
		return false
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.Port() == "" {
			return false
		}
		return validPort(u.Port())
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return false
	}
	return host != "" && validPort(port)
}

func normalize(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		return raw
	}
	if strings.Count(raw, ":") == 1 {
		return raw
	}
	return raw
}

func validPort(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535
}
