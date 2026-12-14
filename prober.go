package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type StrategyMode string

const (
	ModeAuto   StrategyMode = "auto"
	ModeLocal  StrategyMode = "local"
	ModePublic StrategyMode = "public"
)

type TargetStrategy struct {
	ProxyAddr string `json:"proxy_addr"`
	ProxyHost string `json:"proxy_host"`
	Mode      string `json:"mode"`

	SelfIPv4  string `json:"self_ipv4,omitempty"`
	SelfIPv6  string `json:"self_ipv6,omitempty"`
	SelfFQDN  string `json:"self_fqdn,omitempty"`
	BasePort  int    `json:"base_port,omitempty"`

	PublicIPv4 string `json:"public_ipv4"`
	PublicIPv6 string `json:"public_ipv6"`
	PublicFQDN string `json:"public_fqdn"`
	HTTPPort   uint16 `json:"http_port"`
	DNSPort    uint16 `json:"dns_port"`
}

func (s TargetStrategy) Summary() string {
	switch s.Mode {
	case "loopback":
		return fmt.Sprintf("loopback (v4=%s, v6=%s, fqdn=%s)", s.SelfIPv4, s.SelfIPv6, s.SelfFQDN)
	case "subnet-self":
		v6 := s.SelfIPv6
		if v6 == "" {
			v6 = "public:" + s.PublicIPv6
		}
		fqdn := s.SelfFQDN
		if fqdn == "" {
			fqdn = "public:" + s.PublicFQDN
		}
		return fmt.Sprintf("subnet-self (v4=%s, v6=%s, fqdn=%s)", s.SelfIPv4, v6, fqdn)
	default:
		return fmt.Sprintf("public-fallback (http=%s/%d, dns=%d/udp, bind=direct)", s.PublicFQDN, s.HTTPPort, s.DNSPort)
	}
}

type ProbeConfig struct {
	ProxyAddr  string
	ProxyHost  string
	Creds      Credentials
	Timeout    time.Duration
	Mode       StrategyMode
	BasePort   int
	SelfIPv4   string
	SelfIPv6   string
	SelfFQDN   string
	PublicIPv4 string
	PublicIPv6 string
	PublicFQDN string
	HTTPPort   uint16
	DNSPort    uint16
	Parallel   bool
}

func ResolveStrategy(cfg ProbeConfig) TargetStrategy {
	st := TargetStrategy{
		ProxyAddr:  cfg.ProxyAddr,
		ProxyHost:  cfg.ProxyHost,
		BasePort:   cfg.BasePort,
		PublicIPv4: cfg.PublicIPv4,
		PublicIPv6: cfg.PublicIPv6,
		PublicFQDN: cfg.PublicFQDN,
		HTTPPort:   cfg.HTTPPort,
		DNSPort:    cfg.DNSPort,
	}
	if st.PublicIPv4 == "" {
		st.PublicIPv4 = "1.1.1.1"
	}
	if st.PublicIPv6 == "" {
		st.PublicIPv6 = "2606:4700::6810:84e5"
	}
	if st.PublicFQDN == "" {
		st.PublicFQDN = "cp.cloudflare.com"
	}
	if st.HTTPPort == 0 {
		st.HTTPPort = 80
	}
	if st.DNSPort == 0 {
		st.DNSPort = 53
	}

	if cfg.Mode == ModePublic {
		st.Mode = "public-fallback"
		return st
	}

	if cfg.SelfIPv4 != "" || cfg.SelfIPv6 != "" || cfg.SelfFQDN != "" {
		st.Mode = "subnet-self"
		st.SelfIPv4 = cfg.SelfIPv4
		st.SelfIPv6 = cfg.SelfIPv6
		st.SelfFQDN = cfg.SelfFQDN
		return st
	}

	if isLoopbackOrLocalHost(cfg.ProxyHost) {
		st.Mode = "loopback"
		st.SelfIPv4 = "127.0.0.1"
		if hasLocalIPv6Loopback() {
			st.SelfIPv6 = "::1"
		}
		st.SelfFQDN = "localhost"
		return st
	}

	if cfg.Mode == ModeLocal {
		localIP := detectOutboundSourceIP(cfg.ProxyAddr, cfg.Timeout)
		st.Mode = "subnet-self"
		if localIP != nil && localIP.To4() != nil {
			st.SelfIPv4 = localIP.String()
		} else {
			st.SelfIPv4 = "127.0.0.1"
		}
		if localIP != nil && localIP.To4() == nil {
			st.SelfIPv6 = localIP.String()
		} else if hasLocalIPv6Loopback() {
			st.SelfIPv6 = "::1"
		}
		st.SelfFQDN = "localhost"
		return st
	}

	localIP := detectOutboundSourceIP(cfg.ProxyAddr, cfg.Timeout)
	proxyIP := resolveFirstIP(cfg.ProxyHost)
	if localIP != nil && proxyIP != nil && sharesLocalSubnet(localIP, proxyIP) {
		if localIP.To4() != nil {
			if canProxyReachSelfTCP(cfg, localIP.String()) {
				st.Mode = "subnet-self"
				st.SelfIPv4 = localIP.String()
				if v6 := findLocalGlobalOrULAIPv6(); v6 != "" && canProxyReachSelfTCP(cfg, v6) {
					st.SelfIPv6 = v6
				}
				return st
			}
		} else {
			if canProxyReachSelfTCP(cfg, localIP.String()) {
				st.Mode = "subnet-self"
				st.SelfIPv6 = localIP.String()
				return st
			}
		}
	}

	st.Mode = "public-fallback"
	return st
}

func isLoopbackOrLocalHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ifaceIP net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ifaceIP = v.IP
		case *net.IPAddr:
			ifaceIP = v.IP
		}
		if ifaceIP != nil && ifaceIP.Equal(ip) {
			return true
		}
	}
	return false
}

func hasLocalIPv6Loopback() bool {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func detectOutboundSourceIP(proxyAddr string, timeout time.Duration) net.IP {
	c, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil
	}
	defer c.Close()
	if ta, ok := c.LocalAddr().(*net.TCPAddr); ok {
		return ta.IP
	}
	return nil
}

func resolveFirstIP(host string) net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return ip
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return nil
	}
	return ips[0]
}

func sharesLocalSubnet(localIP, proxyIP net.IP) bool {
	if localIP.IsLoopback() && proxyIP.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ipnet.IP.Equal(localIP) && ipnet.Contains(proxyIP) {
			return true
		}
	}
	return false
}

func findLocalGlobalOrULAIPv6() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP == nil {
			continue
		}
		ip := ipnet.IP
		if ip.To4() == nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && ip.IsGlobalUnicast() {
			return ip.String()
		}
	}
	return ""
}

func canProxyReachSelfTCP(cfg ProbeConfig, selfHost string) bool {
	probeTimeout := cfg.Timeout
	if probeTimeout > 1500*time.Millisecond {
		probeTimeout = 1500 * time.Millisecond
	}
	atyp := byte(AtypIPv4)
	if ip := net.ParseIP(selfHost); ip != nil && ip.To4() == nil {
		atyp = AtypIPv6
	}
	res := runSelfConnectProbe(cfg.ProxyAddr, cfg.Creds, atyp, selfHost, cfg.BasePort, probeTimeout)
	return res.OK
}

type CellResult struct {
	Method   Method   `json:"-"`
	AddrType AddrType `json:"-"`

	MethodName   string  `json:"method"`
	AddrTypeName string  `json:"atyp"`
	OK           bool    `json:"ok"`
	Skipped      bool    `json:"skipped,omitempty"`
	Via          string  `json:"via"`
	Target       string  `json:"target,omitempty"`
	BindAddr     string  `json:"bind_addr,omitempty"`
	ReplyCode    byte    `json:"reply_code"`
	Reason       string  `json:"reason,omitempty"`
	RTTMs        float64 `json:"rtt_ms"`
}

func (c CellResult) CompactCell(verbose bool) string {
	if c.Skipped {
		if c.Reason != "" {
			return fmt.Sprintf("SKIP (%s)", c.Reason)
		}
		return "SKIP"
	}
	if c.OK {
		if verbose {
			extra := c.Via
			if c.BindAddr != "" {
				extra += ",bnd=" + c.BindAddr
			}
			return fmt.Sprintf("PASS %5.1fms [%s]", c.RTTMs, extra)
		}
		return fmt.Sprintf("PASS %5.1fms", c.RTTMs)
	}
	reason := c.Reason
	if reason == "" {
		reason = "failed"
	}
	return fmt.Sprintf("FAIL (%s)", reason)
}

func randomToken(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		for i := range b {
			b[i] = byte(i + 1)
		}
	}
	return b
}

func invertToken(in []byte) []byte {
	out := make([]byte, len(in))
	for i, b := range in {
		out[i] = b ^ 0xA5
	}
	return out
}

func listenLocalTCP(atyp byte, host string, preferredPort int) (net.Listener, uint16, error) {
	network := "tcp"
	listenIP := "0.0.0.0"
	if atyp == AtypIPv6 {
		network = "tcp6"
		listenIP = "::"
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			listenIP = "::1"
		}
	} else if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		listenIP = "127.0.0.1"
	}

	if preferredPort > 0 {
		addr := net.JoinHostPort(listenIP, strconv.Itoa(preferredPort))
		if ln, err := net.Listen(network, addr); err == nil {
			return ln, uint16(ln.Addr().(*net.TCPAddr).Port), nil
		}
	}
	addr := net.JoinHostPort(listenIP, "0")
	ln, err := net.Listen(network, addr)
	if err != nil {
		return nil, 0, err
	}
	return ln, uint16(ln.Addr().(*net.TCPAddr).Port), nil
}

func listenLocalUDP(atyp byte, host string, preferredPort int) (*net.UDPConn, uint16, error) {
	network := "udp"
	listenIP := "0.0.0.0"
	if atyp == AtypIPv6 {
		network = "udp6"
		listenIP = "::"
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			listenIP = "::1"
		}
	} else if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		listenIP = "127.0.0.1"
	}

	if preferredPort > 0 {
		uaddr, err := net.ResolveUDPAddr(network, net.JoinHostPort(listenIP, strconv.Itoa(preferredPort)))
		if err == nil {
			if pc, err := net.ListenUDP(network, uaddr); err == nil {
				return pc, uint16(pc.LocalAddr().(*net.UDPAddr).Port), nil
			}
		}
	}
	uaddr, err := net.ResolveUDPAddr(network, net.JoinHostPort(listenIP, "0"))
	if err != nil {
		return nil, 0, err
	}
	pc, err := net.ListenUDP(network, uaddr)
	if err != nil {
		return nil, 0, err
	}
	return pc, uint16(pc.LocalAddr().(*net.UDPAddr).Port), nil
}

func runSelfConnectProbe(proxyAddr string, creds Credentials, atyp byte, selfHost string, basePort int, timeout time.Duration) CellResult {
	start := time.Now()
	res := CellResult{
		Method:       CmdConnect,
		AddrType:     AddrType(atyp),
		MethodName:   Method(CmdConnect).String(),
		AddrTypeName: AddrType(atyp).String(),
		Via:          "self",
	}

	ln, port, err := listenLocalTCP(atyp, selfHost, basePort)
	if err != nil {
		res.Skipped = true
		res.Reason = "no_local_listener"
		return res
	}
	defer ln.Close()

	token := randomToken(8)
	expectedPong := invertToken(token)

	serverErrCh := make(chan error, 1)
	go func() {
		_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(timeout))
		srvConn, err := ln.Accept()
		if err != nil {
			serverErrCh <- err
			return
		}
		defer srvConn.Close()
		_ = srvConn.SetDeadline(time.Now().Add(timeout))
		buf := make([]byte, len(token))
		if _, err := io.ReadFull(srvConn, buf); err != nil {
			serverErrCh <- err
			return
		}
		if !bytes.Equal(buf, token) {
			serverErrCh <- errors.New("token_mismatch")
			return
		}
		_, err = srvConn.Write(expectedPong)
		serverErrCh <- err
	}()

	target := SocksAddr{ATYP: atyp, Host: selfHost, Port: port}
	res.Target = target.String()

	conn, _, err := DialAndAuth(proxyAddr, creds, timeout)
	if err != nil {
		res.Reason = classifyErr(err)
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	rep, err := SendSocksCommand(conn, CmdConnect, target)
	if err != nil {
		res.Reason = classifyErr(err)
		return res
	}
	res.ReplyCode = rep.Rep
	res.BindAddr = rep.Bind.String()
	if rep.Rep != RepSuccess {
		res.Reason = ReplyCodeName(rep.Rep)
		return res
	}

	if _, err := conn.Write(token); err != nil {
		res.Reason = "io_write_err"
		return res
	}
	pong := make([]byte, len(expectedPong))
	if _, err := io.ReadFull(conn, pong); err != nil {
		res.Reason = "io_read_err"
		return res
	}
	if !bytes.Equal(pong, expectedPong) {
		res.Reason = "bad_echo"
		return res
	}
	if srvErr := <-serverErrCh; srvErr != nil {
		res.Reason = "srv_" + classifyErr(srvErr)
		return res
	}

	res.OK = true
	res.RTTMs = float64(time.Since(start).Microseconds()) / 1000.0
	return res
}

func runPublicConnectProbe(proxyAddr string, creds Credentials, atyp byte, host string, port uint16, hostHeader string, timeout time.Duration) CellResult {
	res := CellResult{
		Method:       CmdConnect,
		AddrType:     AddrType(atyp),
		MethodName:   Method(CmdConnect).String(),
		AddrTypeName: AddrType(atyp).String(),
		Via:          "public-http",
	}

	candidates := []string{host}
	if atyp == AtypIPv4 && host == "1.1.1.1" {
		candidates = []string{"104.16.132.229", "1.1.1.1"}
	} else if atyp == AtypIPv6 && host == "2606:4700::6810:84e5" {
		candidates = []string{"2606:4700::6810:84e5", "2606:4700::6810:85e5", "2606:4700:4700::1111"}
	}

	var lastReason string
	for _, candidate := range candidates {
		attemptStart := time.Now()
		target := SocksAddr{ATYP: atyp, Host: candidate, Port: port}
		res.Target = target.String()

		conn, _, err := DialAndAuth(proxyAddr, creds, timeout)
		if err != nil {
			res.Reason = classifyErr(err)
			return res
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))

		rep, err := SendSocksCommand(conn, CmdConnect, target)
		if err != nil {
			_ = conn.Close()
			lastReason = classifyErr(err)
			continue
		}
		res.ReplyCode = rep.Rep
		res.BindAddr = rep.Bind.String()
		if rep.Rep != RepSuccess {
			_ = conn.Close()
			res.Reason = ReplyCodeName(rep.Rep)
			return res
		}

		hdr := hostHeader
		if hdr == "" {
			hdr = candidate
		}
		httpReq := fmt.Sprintf("HEAD /generate_204 HTTP/1.1\r\nHost: %s\r\nUser-Agent: s5probe/1.0\r\nConnection: close\r\n\r\n", hdr)
		if _, err := conn.Write([]byte(httpReq)); err != nil {
			_ = conn.Close()
			lastReason = "http_write_err"
			continue
		}

		buf := make([]byte, 64)
		n, err := io.ReadAtLeast(conn, buf, 12)
		_ = conn.Close()
		if err != nil {
			lastReason = "http_" + classifyErr(err)
			continue
		}
		if !bytes.HasPrefix(buf[:n], []byte("HTTP/1.")) {
			lastReason = "invalid_http_resp"
			continue
		}

		res.OK = true
		res.RTTMs = float64(time.Since(attemptStart).Microseconds()) / 1000.0
		return res
	}

	res.Reason = lastReason
	return res
}

func runBindProbe(proxyAddr, proxyHost string, creds Credentials, atyp byte, hintHost string, timeout time.Duration) CellResult {
	start := time.Now()
	res := CellResult{
		Method:       CmdBind,
		AddrType:     AddrType(atyp),
		MethodName:   Method(CmdBind).String(),
		AddrTypeName: AddrType(atyp).String(),
		Via:          "direct-bind",
	}

	if hintHost == "" {
		switch atyp {
		case AtypIPv4:
			hintHost = "0.0.0.0"
		case AtypIPv6:
			hintHost = "::"
		case AtypDomain:
			hintHost = "localhost"
		}
	}

	target := SocksAddr{ATYP: atyp, Host: hintHost, Port: 0}
	res.Target = target.String()

	ctrlConn, _, err := DialAndAuth(proxyAddr, creds, timeout)
	if err != nil {
		res.Reason = classifyErr(err)
		return res
	}
	defer ctrlConn.Close()
	_ = ctrlConn.SetDeadline(time.Now().Add(timeout))

	rep1, err := SendSocksCommand(ctrlConn, CmdBind, target)
	if err != nil {
		res.Reason = classifyErr(err)
		return res
	}
	res.ReplyCode = rep1.Rep
	res.BindAddr = rep1.Bind.String()
	if rep1.Rep != RepSuccess {
		res.Reason = ReplyCodeName(rep1.Rep)
		return res
	}
	if rep1.Bind.Port == 0 {
		res.Reason = "bind_port_zero"
		return res
	}

	dialEndpoint := NormalizeBindEndpoint(rep1.Bind, proxyHost)
	res.BindAddr = dialEndpoint

	inConn, err := net.DialTimeout("tcp", dialEndpoint, timeout)
	if err != nil {
		res.Reason = "bind_dial_" + classifyErr(err)
		return res
	}
	defer inConn.Close()
	_ = inConn.SetDeadline(time.Now().Add(timeout))

	rep2, err := ReadSocksReply(ctrlConn)
	if err != nil {
		res.Reason = "bind_rep2_" + classifyErr(err)
		return res
	}
	if rep2.Rep != RepSuccess {
		res.ReplyCode = rep2.Rep
		res.Reason = "rep2_" + ReplyCodeName(rep2.Rep)
		return res
	}

	token := randomToken(8)
	expectedPong := invertToken(token)

	errCh := make(chan error, 1)
	go func() {
		if _, err := inConn.Write(token); err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, len(expectedPong))
		if _, err := io.ReadFull(inConn, buf); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(buf, expectedPong) {
			errCh <- errors.New("token_mismatch")
			return
		}
		errCh <- nil
	}()

	recvBuf := make([]byte, len(token))
	if _, err := io.ReadFull(ctrlConn, recvBuf); err != nil {
		res.Reason = "relay_read_err"
		return res
	}
	if !bytes.Equal(recvBuf, token) {
		res.Reason = "relay_corrupt"
		return res
	}
	if _, err := ctrlConn.Write(expectedPong); err != nil {
		res.Reason = "relay_write_err"
		return res
	}
	if err := <-errCh; err != nil {
		res.Reason = "peer_" + classifyErr(err)
		return res
	}

	res.OK = true
	res.RTTMs = float64(time.Since(start).Microseconds()) / 1000.0
	return res
}

func runSelfUDPProbe(proxyAddr, proxyHost string, creds Credentials, atyp byte, selfHost string, basePort int, timeout time.Duration) CellResult {
	start := time.Now()
	res := CellResult{
		Method:       CmdUDPAssociate,
		AddrType:     AddrType(atyp),
		MethodName:   Method(CmdUDPAssociate).String(),
		AddrTypeName: AddrType(atyp).String(),
		Via:          "self",
	}

	echoConn, port, err := listenLocalUDP(atyp, selfHost, basePort)
	if err != nil {
		res.Skipped = true
		res.Reason = "no_local_udp"
		return res
	}
	defer echoConn.Close()

	token := randomToken(8)
	expectedPong := invertToken(token)

	srvErrCh := make(chan error, 1)
	go func() {
		_ = echoConn.SetDeadline(time.Now().Add(timeout))
		buf := make([]byte, 512)
		n, raddr, err := echoConn.ReadFromUDP(buf)
		if err != nil {
			srvErrCh <- err
			return
		}
		if !bytes.Equal(buf[:n], token) {
			srvErrCh <- errors.New("udp_token_mismatch")
			return
		}
		_, err = echoConn.WriteToUDP(expectedPong, raddr)
		srvErrCh <- err
	}()

	target := SocksAddr{ATYP: atyp, Host: selfHost, Port: port}
	res.Target = target.String()

	replyPayload, bindEndpoint, repCode, err := exchangeUDPViaProxy(proxyAddr, proxyHost, creds, target, token, timeout)
	res.ReplyCode = repCode
	res.BindAddr = bindEndpoint
	if err != nil {
		res.Reason = err.Error()
		return res
	}
	if !bytes.Equal(replyPayload, expectedPong) {
		res.Reason = "bad_udp_echo"
		return res
	}
	if srvErr := <-srvErrCh; srvErr != nil {
		res.Reason = "srv_" + classifyErr(srvErr)
		return res
	}

	res.OK = true
	res.RTTMs = float64(time.Since(start).Microseconds()) / 1000.0
	return res
}

func runPublicUDPProbe(proxyAddr, proxyHost string, creds Credentials, atyp byte, dnsHost string, dnsPort uint16, timeout time.Duration) CellResult {
	res := CellResult{
		Method:       CmdUDPAssociate,
		AddrType:     AddrType(atyp),
		MethodName:   Method(CmdUDPAssociate).String(),
		AddrTypeName: AddrType(atyp).String(),
		Via:          "public-dns",
	}

	candidates := []string{dnsHost}
	if atyp == AtypIPv6 && dnsHost == "2606:4700::6810:84e5" {
		candidates = []string{"2606:4700:4700::1111", "2001:4860:4860::8888", dnsHost}
	} else if atyp == AtypDomain && dnsHost == "cp.cloudflare.com" {
		candidates = []string{"one.one.one.one", "dns.google", dnsHost}
	}

	var lastErr error
	for _, host := range candidates {
		attemptStart := time.Now()
		txidBytes := randomToken(2)
		txid := binary.BigEndian.Uint16(txidBytes)
		dnsQuery := buildDNSQuery(txid, fmt.Sprintf("p%04x.example.com", txid))

		target := SocksAddr{ATYP: atyp, Host: host, Port: dnsPort}
		res.Target = target.String()

		replyPayload, bindEndpoint, repCode, err := exchangeUDPViaProxy(proxyAddr, proxyHost, creds, target, dnsQuery, timeout)
		res.ReplyCode = repCode
		res.BindAddr = bindEndpoint
		if err != nil {
			lastErr = err
			if repCode != RepSuccess {
				break
			}
			continue
		}
		if err := validateDNSResponse(replyPayload, txid); err != nil {
			lastErr = err
			continue
		}
		res.OK = true
		res.RTTMs = float64(time.Since(attemptStart).Microseconds()) / 1000.0
		return res
	}

	if lastErr != nil {
		res.Reason = lastErr.Error()
	}
	return res
}

func exchangeUDPViaProxy(proxyAddr, proxyHost string, creds Credentials, target SocksAddr, payload []byte, timeout time.Duration) ([]byte, string, byte, error) {
	ctrlConn, _, err := DialAndAuth(proxyAddr, creds, timeout)
	if err != nil {
		return nil, "", 0, errors.New(classifyErr(err))
	}
	defer ctrlConn.Close()
	_ = ctrlConn.SetDeadline(time.Now().Add(timeout))

	assocAddr := SocksAddr{ATYP: AtypIPv4, Host: "0.0.0.0", Port: 0}
	if target.ATYP == AtypIPv6 {
		assocAddr = SocksAddr{ATYP: AtypIPv6, Host: "::", Port: 0}
	}

	rep, err := SendSocksCommand(ctrlConn, CmdUDPAssociate, assocAddr)
	if err != nil {
		// Retry with 0.0.0.0:0 if proxy rejects IPv6 client hint in UDP ASSOCIATE
		if target.ATYP == AtypIPv6 {
			_ = ctrlConn.Close()
			ctrlConn, _, err = DialAndAuth(proxyAddr, creds, timeout)
			if err != nil {
				return nil, "", 0, errors.New(classifyErr(err))
			}
			defer ctrlConn.Close()
			_ = ctrlConn.SetDeadline(time.Now().Add(timeout))
			rep, err = SendSocksCommand(ctrlConn, CmdUDPAssociate, SocksAddr{ATYP: AtypIPv4, Host: "0.0.0.0", Port: 0})
		}
		if err != nil {
			return nil, "", 0, errors.New(classifyErr(err))
		}
	}

	if rep.Rep != RepSuccess {
		return nil, rep.Bind.String(), rep.Rep, errors.New(ReplyCodeName(rep.Rep))
	}
	if rep.Bind.Port == 0 {
		return nil, rep.Bind.String(), rep.Rep, errors.New("udp_relay_port_zero")
	}

	relayEndpoint := NormalizeBindEndpoint(rep.Bind, proxyHost)
	relayUDPAddr, err := net.ResolveUDPAddr("udp", relayEndpoint)
	if err != nil {
		return nil, relayEndpoint, rep.Rep, errors.New("bad_relay_addr")
	}

	udpNet := "udp4"
	if relayUDPAddr.IP != nil && relayUDPAddr.IP.To4() == nil {
		udpNet = "udp6"
	}
	uconn, err := net.DialUDP(udpNet, nil, relayUDPAddr)
	if err != nil {
		return nil, relayEndpoint, rep.Rep, errors.New("udp_dial_" + classifyErr(err))
	}
	defer uconn.Close()
	_ = uconn.SetDeadline(time.Now().Add(timeout))

	dgram, err := PackUDPDatagram(target, payload)
	if err != nil {
		return nil, relayEndpoint, rep.Rep, errors.New("pack_err")
	}
	if _, err := uconn.Write(dgram); err != nil {
		return nil, relayEndpoint, rep.Rep, errors.New("udp_write_" + classifyErr(err))
	}

	buf := make([]byte, 2048)
	n, err := uconn.Read(buf)
	if err != nil {
		return nil, relayEndpoint, rep.Rep, errors.New("udp_read_" + classifyErr(err))
	}
	_, replyData, err := UnpackUDPDatagram(buf[:n])
	if err != nil {
		return nil, relayEndpoint, rep.Rep, errors.New("udp_unpack_err")
	}
	return replyData, relayEndpoint, rep.Rep, nil
}

func buildDNSQuery(txid uint16, qname string) []byte {
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txid)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf.Write(hdr[:])
	for _, label := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0x00)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], 1)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	buf.Write(tail[:])
	return buf.Bytes()
}

func validateDNSResponse(pkt []byte, expectedTxID uint16) error {
	if len(pkt) < 12 {
		return errors.New("dns_resp_short")
	}
	txid := binary.BigEndian.Uint16(pkt[0:2])
	if txid != expectedTxID {
		return errors.New("dns_txid_mismatch")
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 {
		return errors.New("dns_not_response")
	}
	return nil
}

func classifyErr(err error) string {
	if err == nil {
		return ""
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "eof"):
		return "eof"
	case strings.Contains(msg, "refused"):
		return "conn_refused"
	case strings.Contains(msg, "reset") || strings.Contains(msg, "forcibly closed"):
		return "conn_reset"
	case strings.Contains(msg, "aborted"):
		return "conn_aborted"
	case strings.Contains(msg, "broken pipe"):
		return "broken_pipe"
	case strings.Contains(msg, "unreachable"):
		return "unreachable"
	case strings.Contains(msg, "no such host"):
		return "dns_nxdomain"
	case strings.Contains(msg, "no acceptable"):
		return "auth_no_acceptable"
	case strings.Contains(msg, "auth rejected"):
		return "auth_rejected"
	case strings.Contains(msg, "requires user/pass"):
		return "auth_required"
	case strings.Contains(msg, "reply_hdr"):
		return "reply_hdr_err"
	case strings.Contains(msg, "reply_addr"):
		return "reply_addr_err"
	case strings.Contains(msg, "bad_socks_ver"):
		return "bad_socks_ver"
	default:
		if len(msg) > 24 {
			return "io_error"
		}
		return strings.ReplaceAll(msg, " ", "_")
	}
}
