package dns

import (
	"context"
	"net"
)

type Result struct {
	IPs     []string
	Reverse []string
	CNames  []string
	Errors  []string
}

func Resolve(ctx context.Context, host string) Result {
	var r Result
	resolver := net.DefaultResolver
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		r.Errors = append(r.Errors, "dns lookup: "+err.Error())
	} else {
		for _, ip := range ips {
			r.IPs = append(r.IPs, ip.IP.String())
			names, err := resolver.LookupAddr(ctx, ip.IP.String())
			if err == nil {
				r.Reverse = append(r.Reverse, names...)
			}
		}
	}
	cname, err := resolver.LookupCNAME(ctx, host)
	if err == nil && cname != "" && cname != host+"." {
		r.CNames = append(r.CNames, cname)
	}
	return r
}
