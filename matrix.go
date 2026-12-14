package main

import (
	"sync"
	"time"
)

type MatrixReport struct {
	Target   string          `json:"target"`
	Strategy TargetStrategy  `json:"strategy"`
	Auth     AuthAuditResult `json:"auth"`
	Cells    []CellResult    `json:"matrix"`
	Passed   int             `json:"passed"`
	Failed   int             `json:"failed"`
	Skipped  int             `json:"skipped"`
	TotalMs  float64         `json:"total_ms"`
}

var (
	allMethods   = []Method{CmdConnect, CmdBind, CmdUDPAssociate}
	allAddrTypes = []AddrType{AtypIPv4, AtypIPv6, AtypDomain}
)

func RunMatrix(cfg ProbeConfig, st TargetStrategy, methods []Method, atyps []AddrType) []CellResult {
	if len(methods) == 0 {
		methods = allMethods
	}
	if len(atyps) == 0 {
		atyps = allAddrTypes
	}

	type job struct {
		idx    int
		method Method
		atyp   AddrType
		port   int
	}

	var jobs []job
	idx := 0
	for _, m := range methods {
		for _, a := range atyps {
			port := 0
			if cfg.BasePort > 0 {
				if cfg.Parallel {
					port = cfg.BasePort + idx
				} else {
					port = cfg.BasePort
				}
			}
			jobs = append(jobs, job{idx: idx, method: m, atyp: a, port: port})
			idx++
		}
	}

	results := make([]CellResult, len(jobs))
	if cfg.Parallel {
		var wg sync.WaitGroup
		for _, j := range jobs {
			wg.Add(1)
			go func(jb job) {
				defer wg.Done()
				results[jb.idx] = executeCell(cfg, st, jb.method, jb.atyp, jb.port)
			}(j)
		}
		wg.Wait()
	} else {
		for _, j := range jobs {
			results[j.idx] = executeCell(cfg, st, j.method, j.atyp, j.port)
		}
	}
	return results
}

func executeCell(cfg ProbeConfig, st TargetStrategy, method Method, atyp AddrType, preferredPort int) CellResult {
	switch method {
	case CmdConnect:
		return executeConnectCell(cfg, st, byte(atyp), preferredPort)
	case CmdBind:
		return executeBindCell(cfg, st, byte(atyp))
	case CmdUDPAssociate:
		return executeUDPCell(cfg, st, byte(atyp), preferredPort)
	default:
		return CellResult{
			Method:       method,
			AddrType:     atyp,
			MethodName:   method.String(),
			AddrTypeName: atyp.String(),
			Reason:       "unknown_method",
		}
	}
}

func executeConnectCell(cfg ProbeConfig, st TargetStrategy, atyp byte, preferredPort int) CellResult {
	if st.Mode == "loopback" || st.Mode == "subnet-self" {
		selfHost := selfHostForATYP(st, atyp)
		if selfHost != "" {
			return runSelfConnectProbe(cfg.ProxyAddr, cfg.Creds, atyp, selfHost, preferredPort, cfg.Timeout)
		}
		if st.Mode == "loopback" && atyp == AtypIPv6 {
			return CellResult{
				Method:       CmdConnect,
				AddrType:     AddrType(atyp),
				MethodName:   Method(CmdConnect).String(),
				AddrTypeName: AddrType(atyp).String(),
				Via:          "self",
				Skipped:      true,
				Reason:       "no_local_ipv6",
			}
		}
	}

	pubHost := publicHostForATYP(st, atyp)
	return runPublicConnectProbe(cfg.ProxyAddr, cfg.Creds, atyp, pubHost, st.HTTPPort, st.PublicFQDN, cfg.Timeout)
}

func executeBindCell(cfg ProbeConfig, st TargetStrategy, atyp byte) CellResult {
	hint := selfHostForATYP(st, atyp)
	if hint == "" {
		switch atyp {
		case AtypIPv4:
			hint = "0.0.0.0"
		case AtypIPv6:
			hint = "::"
		case AtypDomain:
			hint = "localhost"
		}
	}
	return runBindProbe(cfg.ProxyAddr, cfg.ProxyHost, cfg.Creds, atyp, hint, cfg.Timeout)
}

func executeUDPCell(cfg ProbeConfig, st TargetStrategy, atyp byte, preferredPort int) CellResult {
	if st.Mode == "loopback" || st.Mode == "subnet-self" {
		selfHost := selfHostForATYP(st, atyp)
		if selfHost != "" {
			return runSelfUDPProbe(cfg.ProxyAddr, cfg.ProxyHost, cfg.Creds, atyp, selfHost, preferredPort, cfg.Timeout)
		}
		if st.Mode == "loopback" && atyp == AtypIPv6 {
			return CellResult{
				Method:       CmdUDPAssociate,
				AddrType:     AddrType(atyp),
				MethodName:   Method(CmdUDPAssociate).String(),
				AddrTypeName: AddrType(atyp).String(),
				Via:          "self",
				Skipped:      true,
				Reason:       "no_local_ipv6",
			}
		}
	}

	dnsHost := publicHostForATYP(st, atyp)
	return runPublicUDPProbe(cfg.ProxyAddr, cfg.ProxyHost, cfg.Creds, atyp, dnsHost, st.DNSPort, cfg.Timeout)
}

func selfHostForATYP(st TargetStrategy, atyp byte) string {
	switch atyp {
	case AtypIPv4:
		return st.SelfIPv4
	case AtypIPv6:
		return st.SelfIPv6
	case AtypDomain:
		return st.SelfFQDN
	default:
		return ""
	}
}

func publicHostForATYP(st TargetStrategy, atyp byte) string {
	switch atyp {
	case AtypIPv4:
		return st.PublicIPv4
	case AtypIPv6:
		return st.PublicIPv6
	case AtypDomain:
		return st.PublicFQDN
	default:
		return st.PublicIPv4
	}
}

func BuildReport(cfg ProbeConfig) (MatrixReport, error) {
	start := time.Now()
	var rep MatrixReport
	rep.Target = cfg.ProxyAddr

	authRes, err := ProbeAuthMethods(cfg.ProxyAddr, cfg.Creds, cfg.Timeout)
	if err != nil {
		return rep, err
	}
	rep.Auth = authRes

	st := ResolveStrategy(cfg)
	rep.Strategy = st

	cells := RunMatrix(cfg, st, nil, nil)
	rep.Cells = cells
	for _, c := range cells {
		switch {
		case c.Skipped:
			rep.Skipped++
		case c.OK:
			rep.Passed++
		default:
			rep.Failed++
		}
	}
	rep.TotalMs = float64(time.Since(start).Microseconds()) / 1000.0
	return rep, nil
}
