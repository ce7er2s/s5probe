package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type testSocksServer struct {
	ln           net.Listener
	allowNoAuth  bool
	allowUser    string
	allowPass    string
	enableConn   bool
	enableBind   bool
	enableUDP    bool
	disableIPv6  bool
	disableFQDN  bool
	fqdnMap      map[string]string
	wg           sync.WaitGroup
}

func startTestSocksServer(t *testing.T, cfg func(*testSocksServer)) *testSocksServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test socks5: %v", err)
	}
	s := &testSocksServer{
		ln:          ln,
		allowNoAuth: true,
		enableConn:  true,
		enableBind:  true,
		enableUDP:   true,
		fqdnMap:     map[string]string{},
	}
	if cfg != nil {
		cfg(s)
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				s.handleConn(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *testSocksServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *testSocksServer) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if hdr[0] != Version5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	chosen := byte(AuthNoAcceptable)
	for _, m := range methods {
		if m == AuthUserPass && s.allowUser != "" {
			chosen = AuthUserPass
			break
		}
	}
	if chosen == AuthNoAcceptable {
		for _, m := range methods {
			if m == AuthNoAuth && s.allowNoAuth {
				chosen = AuthNoAuth
				break
			}
		}
	}

	if _, err := conn.Write([]byte{Version5, chosen}); err != nil {
		return
	}
	if chosen == AuthNoAcceptable {
		return
	}

	if chosen == AuthUserPass {
		var uver [2]byte
		if _, err := io.ReadFull(conn, uver[:]); err != nil {
			return
		}
		ulen := int(uver[1])
		ubuf := make([]byte, ulen+1)
		if _, err := io.ReadFull(conn, ubuf); err != nil {
			return
		}
		user := string(ubuf[:ulen])
		plen := int(ubuf[ulen])
		pbuf := make([]byte, plen)
		if _, err := io.ReadFull(conn, pbuf); err != nil {
			return
		}
		pass := string(pbuf)
		if user != s.allowUser || pass != s.allowPass {
			_, _ = conn.Write([]byte{UserPassVer, 0x01})
			return
		}
		if _, err := conn.Write([]byte{UserPassVer, 0x00}); err != nil {
			return
		}
	}

	var cmdHdr [3]byte
	if _, err := io.ReadFull(conn, cmdHdr[:]); err != nil {
		return
	}
	cmd := cmdHdr[1]
	dst, err := ReadSocksAddr(conn)
	if err != nil {
		return
	}

	if (dst.ATYP == AtypIPv6 && s.disableIPv6) || (dst.ATYP == AtypDomain && s.disableFQDN) {
		_ = writeReply(conn, RepAddrTypeNotSupported, SocksAddr{ATYP: AtypIPv4, Host: "0.0.0.0", Port: 0})
		return
	}

	switch cmd {
	case CmdConnect:
		if !s.enableConn {
			_ = writeReply(conn, RepCmdNotSupported, SocksAddr{ATYP: AtypIPv4, Host: "0.0.0.0", Port: 0})
			return
		}
		s.handleConnect(conn, dst)
	case CmdBind:
		if !s.enableBind {
			_ = writeReply(conn, RepCmdNotSupported, SocksAddr{ATYP: AtypIPv4, Host: "0.0.0.0", Port: 0})
			return
		}
		s.handleBind(conn, dst)
	case CmdUDPAssociate:
		if !s.enableUDP {
			_ = writeReply(conn, RepCmdNotSupported, SocksAddr{ATYP: AtypIPv4, Host: "0.0.0.0", Port: 0})
			return
		}
		s.handleUDP(conn)
	default:
		_ = writeReply(conn, RepCmdNotSupported, SocksAddr{ATYP: AtypIPv4, Host: "0.0.0.0", Port: 0})
	}
}

func (s *testSocksServer) resolveDstHost(dst SocksAddr) string {
	if dst.ATYP == AtypDomain {
		if mapped, ok := s.fqdnMap[dst.Host]; ok {
			return mapped
		}
		if strings.EqualFold(dst.Host, "localhost") {
			return "127.0.0.1"
		}
	}
	return dst.Host
}

func (s *testSocksServer) handleConnect(conn net.Conn, dst SocksAddr) {
	host := s.resolveDstHost(dst)
	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(dst.Port)))
	out, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
	if err != nil {
		_ = writeReply(conn, RepConnectionRefused, SocksAddr{ATYP: AtypIPv4, Host: "0.0.0.0", Port: 0})
		return
	}
	defer out.Close()

	_ = writeReply(conn, RepSuccess, SocksAddr{ATYP: AtypIPv4, Host: "127.0.0.1", Port: uint16(out.LocalAddr().(*net.TCPAddr).Port)})

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(out, conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, out)
		done <- struct{}{}
	}()
	<-done
}

func (s *testSocksServer) handleBind(conn net.Conn, dst SocksAddr) {
	network := "tcp4"
	listenAddr := "127.0.0.1:0"
	bindATYP := byte(AtypIPv4)
	bindHost := "127.0.0.1"
	if dst.ATYP == AtypIPv6 && hasLocalIPv6Loopback() {
		network = "tcp6"
		listenAddr = "[::1]:0"
		bindATYP = AtypIPv6
		bindHost = "::1"
	}

	bln, err := net.Listen(network, listenAddr)
	if err != nil {
		_ = writeReply(conn, RepGeneralFailure, SocksAddr{ATYP: AtypIPv4, Host: "0.0.0.0", Port: 0})
		return
	}
	defer bln.Close()

	bport := uint16(bln.Addr().(*net.TCPAddr).Port)
	if err := writeReply(conn, RepSuccess, SocksAddr{ATYP: bindATYP, Host: bindHost, Port: bport}); err != nil {
		return
	}

	_ = bln.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
	inConn, err := bln.Accept()
	if err != nil {
		_ = writeReply(conn, RepTTLExpired, SocksAddr{ATYP: bindATYP, Host: bindHost, Port: 0})
		return
	}
	defer inConn.Close()

	inTCP := inConn.RemoteAddr().(*net.TCPAddr)
	if err := writeReply(conn, RepSuccess, SocksAddr{ATYP: bindATYP, Host: inTCP.IP.String(), Port: uint16(inTCP.Port)}); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(inConn, conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, inConn)
		done <- struct{}{}
	}()
	<-done
}

func (s *testSocksServer) handleUDP(ctrlConn net.Conn) {
	uaddr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	if err != nil {
		return
	}
	relay, err := net.ListenUDP("udp4", uaddr)
	if err != nil {
		_ = writeReply(ctrlConn, RepGeneralFailure, SocksAddr{ATYP: AtypIPv4, Host: "0.0.0.0", Port: 0})
		return
	}
	defer relay.Close()

	rport := uint16(relay.LocalAddr().(*net.UDPAddr).Port)
	if err := writeReply(ctrlConn, RepSuccess, SocksAddr{ATYP: AtypIPv4, Host: "0.0.0.0", Port: rport}); err != nil {
		return
	}

	_ = relay.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, clientAddr, err := relay.ReadFromUDP(buf)
	if err != nil {
		return
	}
	dst, payload, err := UnpackUDPDatagram(buf[:n])
	if err != nil {
		return
	}
	if (dst.ATYP == AtypIPv6 && s.disableIPv6) || (dst.ATYP == AtypDomain && s.disableFQDN) {
		return
	}

	host := s.resolveDstHost(dst)
	targetUDPAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(dst.Port))))
	if err != nil {
		return
	}
	udpNet := "udp4"
	if targetUDPAddr.IP != nil && targetUDPAddr.IP.To4() == nil {
		udpNet = "udp6"
	}
	outUDP, err := net.DialUDP(udpNet, nil, targetUDPAddr)
	if err != nil {
		return
	}
	defer outUDP.Close()
	_ = outUDP.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := outUDP.Write(payload); err != nil {
		return
	}
	respBuf := make([]byte, 2048)
	rn, err := outUDP.Read(respBuf)
	if err != nil {
		return
	}
	wrapped, err := PackUDPDatagram(dst, respBuf[:rn])
	if err != nil {
		return
	}
	_, _ = relay.WriteToUDP(wrapped, clientAddr)
}

func writeReply(w io.Writer, rep byte, bind SocksAddr) error {
	ab, err := bind.MarshalWire()
	if err != nil {
		return err
	}
	pkt := make([]byte, 3+len(ab))
	pkt[0] = Version5
	pkt[1] = rep
	pkt[2] = 0x00
	copy(pkt[3:], ab)
	_, err = w.Write(pkt)
	return err
}

func TestLoopbackFullMatrixAndAuth(t *testing.T) {
	srv := startTestSocksServer(t, func(s *testSocksServer) {
		s.allowNoAuth = true
		s.allowUser = "alice"
		s.allowPass = "secret"
	})

	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"-u", "alice:secret", "-p", "-v", srv.Addr()}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d; stderr=%s\nstdout=%s", code, stderr.String(), stdout.String())
	}

	out := stdout.String()
	if !strings.Contains(out, "userpass=OK") {
		t.Errorf("expected userpass=OK in output:\n%s", out)
	}
	if !strings.Contains(out, "CONNECT") || !strings.Contains(out, "BIND") || !strings.Contains(out, "UDP_ASSOC") {
		t.Errorf("missing methods in matrix output:\n%s", out)
	}
	if !strings.Contains(out, "9/9 passed") && !strings.Contains(out, "6/9 passed") {
		t.Errorf("unexpected summary in output:\n%s", out)
	}
}

func TestPartialCapabilitiesAndJSON(t *testing.T) {
	srv := startTestSocksServer(t, func(s *testSocksServer) {
		s.enableBind = false
		s.disableIPv6 = true
	})

	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"--json", "--port", "10033", srv.Addr()}, &stdout, &stderr)
	if code != exitFail {
		t.Fatalf("expected exit 1 on partial failures, got %d", code)
	}

	var rep MatrixReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json output: %v\nraw:\n%s", err, stdout.String())
	}

	if rep.Passed != 4 {
		t.Errorf("expected 4 passed cells, got %d (failed=%d, skipped=%d)", rep.Passed, rep.Failed, rep.Skipped)
	}

	for _, c := range rep.Cells {
		if c.MethodName == "BIND" && c.AddrTypeName == "IPv4" {
			if c.OK || c.Reason != "cmd_not_supported" {
				t.Errorf("expected BIND/IPv4 to fail with cmd_not_supported, got ok=%v reason=%s", c.OK, c.Reason)
			}
		}
		if c.AddrTypeName == "IPv6" && !c.Skipped {
			if c.OK || c.Reason != "atyp_not_supported" {
				t.Errorf("expected IPv6 to fail with atyp_not_supported, got ok=%v reason=%s", c.OK, c.Reason)
			}
		}
	}
}

func TestPublicFallbackModeWithMockHTTPAndDNS(t *testing.T) {
	httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("http listen: %v", err)
	}
	defer httpLn.Close()
	go func() {
		for {
			c, err := httpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"))
			}(c)
		}
	}()
	httpPort := uint16(httpLn.Addr().(*net.TCPAddr).Port)

	dnsAddr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	dnsConn, err := net.ListenUDP("udp4", dnsAddr)
	if err != nil {
		t.Fatalf("dns listen: %v", err)
	}
	defer dnsConn.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, raddr, err := dnsConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n >= 12 {
				resp := make([]byte, n)
				copy(resp, buf[:n])
				flags := binary.BigEndian.Uint16(resp[2:4]) | 0x8000
				binary.BigEndian.PutUint16(resp[2:4], flags)
				_, _ = dnsConn.WriteToUDP(resp, raddr)
			}
		}
	}()
	dnsPort := uint16(dnsConn.LocalAddr().(*net.UDPAddr).Port)

	srv := startTestSocksServer(t, func(s *testSocksServer) {
		s.fqdnMap["cp.cloudflare.com"] = "127.0.0.1"
		s.fqdnMap["one.one.one.one"] = "127.0.0.1"
		s.disableIPv6 = true
	})

	_, host, creds, _ := parseTargetSpec(srv.Addr(), "")
	cfg := ProbeConfig{
		ProxyAddr:  srv.Addr(),
		ProxyHost:  host,
		Creds:      creds,
		Timeout:    2 * time.Second,
		Mode:       ModePublic,
		PublicIPv4: "127.0.0.1",
		PublicIPv6: "::1",
		PublicFQDN: "cp.cloudflare.com",
		HTTPPort:   httpPort,
		DNSPort:    dnsPort,
		Parallel:   true,
	}

	rep, err := BuildReport(cfg)
	if err != nil {
		t.Fatalf("BuildReport failed: %v", err)
	}
	if rep.Strategy.Mode != "public-fallback" {
		t.Fatalf("expected public-fallback strategy, got %s", rep.Strategy.Mode)
	}

	for _, c := range rep.Cells {
		if c.AddrType == AtypIPv4 || c.AddrType == AtypDomain {
			if !c.OK {
				t.Errorf("cell %s/%s via %s failed: %s", c.MethodName, c.AddrTypeName, c.Via, c.Reason)
			}
		}
	}
}

func TestGNUFlagsHelpUsageVersion(t *testing.T) {
	for _, flagArg := range []string{"--version", "-V", "--usage", "--help", "-h"} {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{flagArg}, &stdout, &stderr)
		if code != exitOK {
			t.Errorf("flag %s exited with %d, expected 0", flagArg, code)
		}
		if stdout.Len() == 0 {
			t.Errorf("flag %s produced empty stdout", flagArg)
		}
	}

	for _, sh := range []string{"bash", "zsh", "fish", "powershell"} {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"--completion", sh}, &stdout, &stderr)
		if code != exitOK {
			t.Errorf("--completion %s exited with %d, stderr=%s", sh, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "s5probe") {
			t.Errorf("--completion %s missing s5probe in script", sh)
		}
	}
}

func TestClusteredFlagsAndTruncatedReply(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 32)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte{Version5, AuthNoAuth})
				n, err := conn.Read(buf)
				if err != nil || n < 2 {
					return
				}
				// Send truncated 2-byte error reply {0x05, 0x07} without BND.ADDR and immediately close
				_, _ = conn.Write([]byte{Version5, RepCmdNotSupported})
			}(c)
		}
	}()

	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"-sj", "-mpublic", ln.Addr().String()}, &stdout, &stderr)
	if code != exitFail {
		t.Fatalf("expected exit 1, got %d; stderr=%s", code, stderr.String())
	}

	var rep MatrixReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	for _, c := range rep.Cells {
		if c.Reason != "cmd_not_supported" {
			t.Errorf("expected truncated reply to still parse as cmd_not_supported, got %q", c.Reason)
		}
	}
}
