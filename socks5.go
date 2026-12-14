package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	Version5 = 0x05

	AuthNoAuth      = 0x00
	AuthGSSAPI      = 0x01
	AuthUserPass    = 0x02
	AuthNoAcceptable = 0xFF

	UserPassVer = 0x01

	CmdConnect      = 0x01
	CmdBind         = 0x02
	CmdUDPAssociate = 0x03

	AtypIPv4   = 0x01
	AtypDomain = 0x03
	AtypIPv6   = 0x04

	RepSuccess              = 0x00
	RepGeneralFailure       = 0x01
	RepConnectionNotAllowed = 0x02
	RepNetworkUnreachable   = 0x03
	RepHostUnreachable      = 0x04
	RepConnectionRefused    = 0x05
	RepTTLExpired           = 0x06
	RepCmdNotSupported      = 0x07
	RepAddrTypeNotSupported = 0x08
)

type Method uint8

func (m Method) String() string {
	switch m {
	case CmdConnect:
		return "CONNECT"
	case CmdBind:
		return "BIND"
	case CmdUDPAssociate:
		return "UDP_ASSOC"
	default:
		return fmt.Sprintf("CMD(0x%02x)", uint8(m))
	}
}

type AddrType uint8

func (a AddrType) String() string {
	switch a {
	case AtypIPv4:
		return "IPv4"
	case AtypIPv6:
		return "IPv6"
	case AtypDomain:
		return "FQDN"
	default:
		return fmt.Sprintf("ATYP(0x%02x)", uint8(a))
	}
}

func ReplyCodeName(rep byte) string {
	switch rep {
	case RepSuccess:
		return "succeeded"
	case RepGeneralFailure:
		return "general_failure"
	case RepConnectionNotAllowed:
		return "not_allowed"
	case RepNetworkUnreachable:
		return "net_unreachable"
	case RepHostUnreachable:
		return "host_unreachable"
	case RepConnectionRefused:
		return "conn_refused"
	case RepTTLExpired:
		return "ttl_expired"
	case RepCmdNotSupported:
		return "cmd_not_supported"
	case RepAddrTypeNotSupported:
		return "atyp_not_supported"
	default:
		return fmt.Sprintf("rep_0x%02x", rep)
	}
}

func AuthMethodName(m byte) string {
	switch m {
	case AuthNoAuth:
		return "NONE(0x00)"
	case AuthGSSAPI:
		return "GSSAPI(0x01)"
	case AuthUserPass:
		return "USERPASS(0x02)"
	case AuthNoAcceptable:
		return "REJECT(0xFF)"
	default:
		return fmt.Sprintf("IANA/PRIV(0x%02x)", m)
	}
}

type SocksAddr struct {
	ATYP byte
	Host string
	Port uint16
}

func (a SocksAddr) String() string {
	return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
}

func (a SocksAddr) MarshalWire() ([]byte, error) {
	switch a.ATYP {
	case AtypIPv4:
		ip := net.ParseIP(a.Host)
		if ip == nil {
			return nil, fmt.Errorf("invalid IPv4 address %q", a.Host)
		}
		ip4 := ip.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("not an IPv4 address %q", a.Host)
		}
		buf := make([]byte, 1+4+2)
		buf[0] = AtypIPv4
		copy(buf[1:5], ip4)
		binary.BigEndian.PutUint16(buf[5:7], a.Port)
		return buf, nil

	case AtypIPv6:
		ip := net.ParseIP(a.Host)
		if ip == nil {
			return nil, fmt.Errorf("invalid IPv6 address %q", a.Host)
		}
		ip16 := ip.To16()
		if ip16 == nil || ip.To4() != nil {
			return nil, fmt.Errorf("not an IPv6 address %q", a.Host)
		}
		buf := make([]byte, 1+16+2)
		buf[0] = AtypIPv6
		copy(buf[1:17], ip16)
		binary.BigEndian.PutUint16(buf[17:19], a.Port)
		return buf, nil

	case AtypDomain:
		host := strings.TrimSuffix(a.Host, ".")
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid domain length %d", len(host))
		}
		buf := make([]byte, 1+1+len(host)+2)
		buf[0] = AtypDomain
		buf[1] = byte(len(host))
		copy(buf[2:2+len(host)], host)
		binary.BigEndian.PutUint16(buf[2+len(host):], a.Port)
		return buf, nil

	default:
		return nil, fmt.Errorf("unsupported ATYP 0x%02x", a.ATYP)
	}
}

func ReadSocksAddr(r io.Reader) (SocksAddr, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return SocksAddr{}, err
	}
	var addr SocksAddr
	addr.ATYP = atyp[0]
	switch addr.ATYP {
	case AtypIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return SocksAddr{}, err
		}
		addr.Host = net.IP(buf[:4]).String()
		addr.Port = binary.BigEndian.Uint16(buf[4:6])
	case AtypIPv6:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return SocksAddr{}, err
		}
		addr.Host = net.IP(buf[:16]).String()
		addr.Port = binary.BigEndian.Uint16(buf[16:18])
	case AtypDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(r, dlen[:]); err != nil {
			return SocksAddr{}, err
		}
		buf := make([]byte, int(dlen[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return SocksAddr{}, err
		}
		addr.Host = string(buf[:dlen[0]])
		addr.Port = binary.BigEndian.Uint16(buf[dlen[0]:])
	default:
		return SocksAddr{}, fmt.Errorf("invalid ATYP 0x%02x", addr.ATYP)
	}
	return addr, nil
}

type SocksReply struct {
	Ver  byte
	Rep  byte
	Rsv  byte
	Bind SocksAddr
}

func SendSocksCommand(rw io.ReadWriter, cmd byte, target SocksAddr) (SocksReply, error) {
	addrBytes, err := target.MarshalWire()
	if err != nil {
		return SocksReply{}, err
	}
	req := make([]byte, 3+len(addrBytes))
	req[0] = Version5
	req[1] = cmd
	req[2] = 0x00
	copy(req[3:], addrBytes)

	if _, err := rw.Write(req); err != nil {
		return SocksReply{}, fmt.Errorf("write request: %w", err)
	}
	return ReadSocksReply(rw)
}

func ReadSocksReply(r io.Reader) (SocksReply, error) {
	var hdr [3]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		if n >= 2 && hdr[0] == Version5 && hdr[1] != RepSuccess {
			return SocksReply{Ver: hdr[0], Rep: hdr[1]}, nil
		}
		return SocksReply{}, fmt.Errorf("reply_hdr: %w", err)
	}
	if hdr[0] != Version5 {
		return SocksReply{}, fmt.Errorf("bad_socks_ver_0x%02x", hdr[0])
	}
	bindAddr, err := ReadSocksAddr(r)
	if err != nil {
		if hdr[1] != RepSuccess {
			return SocksReply{Ver: hdr[0], Rep: hdr[1], Rsv: hdr[2]}, nil
		}
		return SocksReply{}, fmt.Errorf("reply_addr: %w", err)
	}
	return SocksReply{
		Ver:  hdr[0],
		Rep:  hdr[1],
		Rsv:  hdr[2],
		Bind: bindAddr,
	}, nil
}

type Credentials struct {
	Username string
	Password string
	HasAuth  bool
}

type AuthAuditResult struct {
	SupportedMethods []byte   `json:"-"`
	SupportedNames   []string `json:"supported_methods"`
	PreferredMethod  string   `json:"preferred_method"`
	UserPassTested   bool     `json:"userpass_tested"`
	UserPassOK       bool     `json:"userpass_ok,omitempty"`
	UserPassError    string   `json:"userpass_error,omitempty"`
	RTTMs            float64  `json:"rtt_ms"`
}

func DialAndAuth(proxyAddr string, creds Credentials, timeout time.Duration) (net.Conn, byte, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, 0, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	methods := []byte{AuthNoAuth}
	if creds.HasAuth {
		methods = []byte{AuthUserPass, AuthNoAuth}
	}

	req := make([]byte, 2+len(methods))
	req[0] = Version5
	req[1] = byte(len(methods))
	copy(req[2:], methods)

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("greeting write: %w", err)
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("greeting read: %w", err)
	}
	if resp[0] != Version5 {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("invalid SOCKS version 0x%02x", resp[0])
	}

	chosen := resp[1]
	switch chosen {
	case AuthNoAuth:
		return conn, chosen, nil

	case AuthUserPass:
		if !creds.HasAuth {
			_ = conn.Close()
			return nil, chosen, errors.New("proxy requires user/pass auth (-u user:pass)")
		}
		if err := negotiateUserPass(conn, creds.Username, creds.Password); err != nil {
			_ = conn.Close()
			return nil, chosen, err
		}
		return conn, chosen, nil

	case AuthNoAcceptable:
		_ = conn.Close()
		return nil, chosen, errors.New("no acceptable auth methods (0xFF)")

	default:
		_ = conn.Close()
		return nil, chosen, fmt.Errorf("unsupported auth method selected by server: 0x%02x", chosen)
	}
}

func negotiateUserPass(rw io.ReadWriter, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return errors.New("username or password exceeds 255 bytes")
	}
	buf := make([]byte, 3+len(user)+len(pass))
	buf[0] = UserPassVer
	buf[1] = byte(len(user))
	copy(buf[2:2+len(user)], user)
	buf[2+len(user)] = byte(len(pass))
	copy(buf[3+len(user):], pass)

	if _, err := rw.Write(buf); err != nil {
		return fmt.Errorf("userpass write: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(rw, resp[:]); err != nil {
		return fmt.Errorf("userpass read: %w", err)
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("auth rejected (status=0x%02x)", resp[1])
	}
	return nil
}

func ProbeAuthMethods(proxyAddr string, creds Credentials, timeout time.Duration) (AuthAuditResult, error) {
	start := time.Now()
	var res AuthAuditResult

	pref, err := probeSingleGreeting(proxyAddr, []byte{AuthNoAuth, AuthGSSAPI, AuthUserPass}, timeout)
	if err != nil {
		return res, err
	}
	res.RTTMs = float64(time.Since(start).Microseconds()) / 1000.0
	res.PreferredMethod = AuthMethodName(pref)

	candidates := []byte{AuthNoAuth, AuthGSSAPI, AuthUserPass}
	for _, m := range candidates {
		chosen, err := probeSingleGreeting(proxyAddr, []byte{m}, timeout)
		if err == nil && chosen == m {
			res.SupportedMethods = append(res.SupportedMethods, m)
			res.SupportedNames = append(res.SupportedNames, AuthMethodName(m))
		}
	}

	if creds.HasAuth {
		res.UserPassTested = true
		conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
		if err != nil {
			res.UserPassError = err.Error()
			return res, nil
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		_, _ = conn.Write([]byte{Version5, 1, AuthUserPass})
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			_ = conn.Close()
			res.UserPassError = err.Error()
			return res, nil
		}
		if hdr[1] != AuthUserPass {
			_ = conn.Close()
			res.UserPassError = fmt.Sprintf("server rejected 0x02 (got 0x%02x)", hdr[1])
			return res, nil
		}
		if err := negotiateUserPass(conn, creds.Username, creds.Password); err != nil {
			_ = conn.Close()
			res.UserPassError = err.Error()
		} else {
			_ = conn.Close()
			res.UserPassOK = true
		}
	}

	return res, nil
}

func probeSingleGreeting(proxyAddr string, methods []byte, timeout time.Duration) (byte, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req := make([]byte, 2+len(methods))
	req[0] = Version5
	req[1] = byte(len(methods))
	copy(req[2:], methods)
	if _, err := conn.Write(req); err != nil {
		return 0, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return 0, err
	}
	if resp[0] != Version5 {
		return 0, fmt.Errorf("not a SOCKS5 server (version=0x%02x)", resp[0])
	}
	return resp[1], nil
}

func PackUDPDatagram(target SocksAddr, payload []byte) ([]byte, error) {
	addrBytes, err := target.MarshalWire()
	if err != nil {
		return nil, err
	}
	pkt := make([]byte, 3+len(addrBytes)+len(payload))
	pkt[0] = 0x00
	pkt[1] = 0x00
	pkt[2] = 0x00
	copy(pkt[3:3+len(addrBytes)], addrBytes)
	copy(pkt[3+len(addrBytes):], payload)
	return pkt, nil
}

func UnpackUDPDatagram(pkt []byte) (SocksAddr, []byte, error) {
	if len(pkt) < 4 {
		return SocksAddr{}, nil, errors.New("udp packet too short")
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 {
		return SocksAddr{}, nil, fmt.Errorf("non-zero UDP RSV 0x%02x%02x", pkt[0], pkt[1])
	}
	if pkt[2] != 0x00 {
		return SocksAddr{}, nil, fmt.Errorf("unexpected UDP fragment 0x%02x", pkt[2])
	}
	r := strings.NewReader(string(pkt[3:]))
	addr, err := ReadSocksAddr(r)
	if err != nil {
		return SocksAddr{}, nil, err
	}
	consumed := len(pkt) - 3 - r.Len()
	return addr, pkt[3+consumed:], nil
}

// NormalizeBindEndpoint replaces unspecified bind IPs (0.0.0.0 or ::) with the proxy host.
func NormalizeBindEndpoint(bindAddr SocksAddr, proxyHost string) string {
	ip := net.ParseIP(bindAddr.Host)
	if bindAddr.Host == "" || (ip != nil && ip.IsUnspecified()) {
		return net.JoinHostPort(proxyHost, strconv.Itoa(int(bindAddr.Port)))
	}
	return bindAddr.String()
}
