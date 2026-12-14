package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

const (
	progName    = "s5probe"
	progVersion = "0.1.0"

	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

type cliOptions struct {
	auth     string
	timeout  time.Duration
	port     int
	parallel bool
	mode     string
	selfV4   string
	selfV6   string
	selfFQDN string
	pubV4    string
	pubV6    string
	pubFQDN  string
	jsonOut  bool
	quiet    bool
	verbose  bool
	version  bool
	usage    bool
	help     bool
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	var opts cliOptions

	fs := flag.NewFlagSet(progName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	fs.StringVar(&opts.auth, "u", "", "")
	fs.StringVar(&opts.auth, "user", "", "")
	fs.DurationVar(&opts.timeout, "t", 3*time.Second, "")
	fs.DurationVar(&opts.timeout, "timeout", 3*time.Second, "")
	fs.IntVar(&opts.port, "P", 0, "")
	fs.IntVar(&opts.port, "port", 0, "")
	fs.BoolVar(&opts.parallel, "p", false, "")
	fs.BoolVar(&opts.parallel, "parallel", false, "")
	fs.StringVar(&opts.mode, "m", string(ModeAuto), "")
	fs.StringVar(&opts.mode, "mode", string(ModeAuto), "")
	fs.StringVar(&opts.selfV4, "self-v4", "", "")
	fs.StringVar(&opts.selfV6, "self-v6", "", "")
	fs.StringVar(&opts.selfFQDN, "self-fqdn", "", "")
	fs.StringVar(&opts.pubV4, "pub-v4", "1.1.1.1", "")
	fs.StringVar(&opts.pubV6, "pub-v6", "2606:4700:4700::1111", "")
	fs.StringVar(&opts.pubFQDN, "pub-fqdn", "cp.cloudflare.com", "")
	fs.BoolVar(&opts.jsonOut, "j", false, "")
	fs.BoolVar(&opts.jsonOut, "json", false, "")
	fs.BoolVar(&opts.quiet, "q", false, "")
	fs.BoolVar(&opts.quiet, "quiet", false, "")
	fs.BoolVar(&opts.verbose, "v", false, "")
	fs.BoolVar(&opts.verbose, "verbose", false, "")
	fs.BoolVar(&opts.version, "V", false, "")
	fs.BoolVar(&opts.version, "version", false, "")
	fs.BoolVar(&opts.usage, "usage", false, "")
	fs.BoolVar(&opts.help, "h", false, "")
	fs.BoolVar(&opts.help, "help", false, "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printHelp(stdout)
			return exitOK
		}
		fmt.Fprintf(stderr, "%s: %v\n", progName, err)
		fmt.Fprintf(stderr, "Try '%s --help' or '%s --usage' for more information.\n", progName, progName)
		return exitUsage
	}

	if opts.help {
		printHelp(stdout)
		return exitOK
	}
	if opts.usage {
		printShortUsage(stdout)
		return exitOK
	}
	if opts.version {
		printVersion(stdout)
		return exitOK
	}

	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintf(stderr, "%s: missing proxy target operand\n", progName)
		fmt.Fprintf(stderr, "Try '%s --help' or '%s --usage' for more information.\n", progName, progName)
		return exitUsage
	}
	if len(rest) > 1 {
		fmt.Fprintf(stderr, "%s: extra operand %q\n", progName, rest[1])
		fmt.Fprintf(stderr, "Try '%s --help' or '%s --usage' for more information.\n", progName, progName)
		return exitUsage
	}

	mode := StrategyMode(strings.ToLower(opts.mode))
	if mode != ModeAuto && mode != ModeLocal && mode != ModePublic {
		fmt.Fprintf(stderr, "%s: invalid mode %q (expected auto, local, or public)\n", progName, opts.mode)
		return exitUsage
	}

	proxyAddr, proxyHost, creds, err := parseTargetSpec(rest[0], opts.auth)
	if err != nil {
		fmt.Fprintf(stderr, "%s: invalid target %q: %v\n", progName, rest[0], err)
		return exitUsage
	}

	cfg := ProbeConfig{
		ProxyAddr:  proxyAddr,
		ProxyHost:  proxyHost,
		Creds:      creds,
		Timeout:    opts.timeout,
		Mode:       mode,
		BasePort:   opts.port,
		SelfIPv4:   opts.selfV4,
		SelfIPv6:   opts.selfV6,
		SelfFQDN:   opts.selfFQDN,
		PublicIPv4: opts.pubV4,
		PublicIPv6: opts.pubV6,
		PublicFQDN: opts.pubFQDN,
		HTTPPort:   80,
		DNSPort:    53,
		Parallel:   opts.parallel,
	}

	report, err := BuildReport(cfg)
	if err != nil {
		if opts.jsonOut {
			_ = json.NewEncoder(stdout).Encode( map[string]any{
				"target": cfg.ProxyAddr,
				"error":  err.Error(),
			})
		} else if !opts.quiet {
			fmt.Fprintf(stderr, "%s: %s: %v\n", progName, cfg.ProxyAddr, err)
		}
		return exitUsage
	}

	if opts.jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else if !opts.quiet {
		renderReport(stdout, report, opts.verbose)
	}

	if report.Auth.UserPassTested && !report.Auth.UserPassOK {
		return exitFail
	}
	if report.Failed > 0 || report.Passed == 0 {
		return exitFail
	}
	return exitOK
}

func parseTargetSpec(rawTarget, authFlag string) (proxyAddr, proxyHost string, creds Credentials, err error) {
	if authFlag != "" {
		creds = parseUserPass(authFlag)
	}

	target := strings.TrimSpace(rawTarget)
	if strings.Contains(target, "://") {
		u, uerr := url.Parse(target)
		if uerr != nil {
			return "", "", creds, uerr
		}
		if u.Scheme != "socks5" && u.Scheme != "socks5h" && u.Scheme != "socks" {
			return "", "", creds, fmt.Errorf("unsupported scheme %q", u.Scheme)
		}
		if u.User != nil && !creds.HasAuth {
			pw, _ := u.User.Password()
			creds = Credentials{
				Username: u.User.Username(),
				Password: pw,
				HasAuth:  true,
			}
		}
		target = u.Host
	} else if atIdx := strings.LastIndex(target, "@"); atIdx != -1 {
		userPart := target[:atIdx]
		target = target[atIdx+1:]
		if !creds.HasAuth {
			creds = parseUserPass(userPart)
		}
	}

	host, port, splitErr := net.SplitHostPort(target)
	if splitErr != nil {
		host = strings.Trim(target, "[]")
		port = "1080"
	}
	if host == "" {
		return "", "", creds, errors.New("empty host")
	}
	return net.JoinHostPort(host, port), host, creds, nil
}

func parseUserPass(s string) Credentials {
	if idx := strings.IndexByte(s, ':'); idx != -1 {
		return Credentials{
			Username: s[:idx],
			Password: s[idx+1:],
			HasAuth:  true,
		}
	}
	return Credentials{
		Username: s,
		Password: "",
		HasAuth:  true,
	}
}

func renderReport(w io.Writer, rep MatrixReport, verbose bool) {
	authMethods := "none"
	if len(rep.Auth.SupportedNames) > 0 {
		authMethods = strings.Join(rep.Auth.SupportedNames, " ")
	}
	authLine := fmt.Sprintf("auth=%s pref=%s", authMethods, rep.Auth.PreferredMethod)
	if rep.Auth.UserPassTested {
		if rep.Auth.UserPassOK {
			authLine += " userpass=OK"
		} else {
			authLine += fmt.Sprintf(" userpass=FAIL(%s)", rep.Auth.UserPassError)
		}
	}

	fmt.Fprintf(w, "TARGET    %s (%.1fms)\n", rep.Target, rep.Auth.RTTMs)
	fmt.Fprintf(w, "AUTH      %s\n", authLine)
	fmt.Fprintf(w, "STRATEGY  %s\n\n", rep.Strategy.Summary())

	cellMap := make(map[Method]map[AddrType]CellResult)
	for _, m := range allMethods {
		cellMap[m] = make(map[AddrType]CellResult)
	}
	for _, c := range rep.Cells {
		cellMap[c.Method][c.AddrType] = c
	}

	tw := tabwriter.NewWriter(w, 0, 4, 3, ' ', 0)
	fmt.Fprintf(tw, "METHOD\tIPv4 (0x01)\tIPv6 (0x04)\tFQDN (0x03)\n")
	fmt.Fprintf(tw, "------\t-----------\t-----------\t-----------\n")
	for _, m := range allMethods {
		c4 := cellMap[m][AtypIPv4].CompactCell(verbose)
		c6 := cellMap[m][AtypIPv6].CompactCell(verbose)
		cd := cellMap[m][AtypDomain].CompactCell(verbose)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", m.String(), c4, c6, cd)
	}
	_ = tw.Flush()

	fmt.Fprintf(w, "\nSUMMARY   %d/9 passed, %d failed, %d skipped (%.1fms total)\n",
		rep.Passed, rep.Failed, rep.Skipped, rep.TotalMs)
}

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "%s %s\n", progName, progVersion)
}

func printShortUsage(w io.Writer) {
	fmt.Fprintf(w, "Usage: %s [-pjqvVh] [-u USER:PASS] [-t DURATION] [-P PORT] [-m MODE]\n", progName)
	fmt.Fprintf(w, "       [--self-v4 IP] [--self-v6 IP] [--self-fqdn DOMAIN]\n")
	fmt.Fprintf(w, "       [--pub-v4 IP] [--pub-v6 IP] [--pub-fqdn DOMAIN]\n")
	fmt.Fprintf(w, "       [--json] [--quiet] [--verbose] [--version] [--usage] [--help]\n")
	fmt.Fprintf(w, "       [socks5://][USER:PASS@]HOST[:PORT]\n")
}

func printHelp(w io.Writer) {
	fmt.Fprintf(w, "Usage: %s [OPTION]... [socks5://][USER:PASS@]HOST[:PORT]\n", progName)
	fmt.Fprintf(w, "Active SOCKS5 protocol capability scanner (CONNECT, BIND, UDP ASSOCIATE x IPv4, IPv6, FQDN).\n\n")
	fmt.Fprintf(w, "Options:\n")
	fmt.Fprintf(w, "  -u, --user USER:PASS     credentials for RFC 1929 username/password auth\n")
	fmt.Fprintf(w, "  -t, --timeout DURATION   per-operation network timeout (default 3s)\n")
	fmt.Fprintf(w, "  -P, --port PORT          preferred local base port for self-probes (e.g. 10033)\n")
	fmt.Fprintf(w, "  -p, --parallel           execute 3x3 probe matrix concurrently\n")
	fmt.Fprintf(w, "  -m, --mode MODE          probe strategy: auto, local, public (default auto)\n")
	fmt.Fprintf(w, "      --self-v4 IP         override local IPv4 address for self-probing\n")
	fmt.Fprintf(w, "      --self-v6 IP         override local IPv6 address for self-probing\n")
	fmt.Fprintf(w, "      --self-fqdn DOMAIN   override local FQDN for self-probing\n")
	fmt.Fprintf(w, "      --pub-v4 IP          public IPv4 endpoint for fallback (default 1.1.1.1)\n")
	fmt.Fprintf(w, "      --pub-v6 IP          public IPv6 endpoint for fallback (default 2606:4700:4700::1111)\n")
	fmt.Fprintf(w, "      --pub-fqdn DOMAIN    public FQDN endpoint for fallback (default cp.cloudflare.com)\n")
	fmt.Fprintf(w, "  -j, --json               output report as JSON\n")
	fmt.Fprintf(w, "  -q, --quiet              suppress normal output, exit status only\n")
	fmt.Fprintf(w, "  -v, --verbose            display probe mechanism and bound relay endpoints\n")
	fmt.Fprintf(w, "  -V, --version            output version information and exit\n")
	fmt.Fprintf(w, "      --usage              give a short usage message\n")
	fmt.Fprintf(w, "  -h, --help               display this help and exit\n\n")
	fmt.Fprintf(w, "Exit status:\n")
	fmt.Fprintf(w, "  0  all executed probes succeeded\n")
	fmt.Fprintf(w, "  1  one or more capability probes failed\n")
	fmt.Fprintf(w, "  2  command-line usage error or target unreachable\n")
}
