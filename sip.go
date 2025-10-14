package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var initialLocalSpiC uint32
var initialLocalSpiS uint32
var initialLocalPortC int
var initialLocalPortS int

func setInitialLocalSpis(spiC, spiS uint32) {
	initialLocalSpiC = spiC
	initialLocalSpiS = spiS
}

func setInitialLocalPorts(portC, portS int) {
	initialLocalPortC = portC
	initialLocalPortS = portS
}

type SIPClient struct {
	LocalIP    string
	LocalPort  int
	RemoteAddr string
    Conn       net.Conn
    UDPConnC   *net.UDPConn
    UDPConnS   *net.UDPConn
	CallID     string
	Branch     string
	Tag        string
	ContactID  string
	CSeq       int
	ServiceRoute string
	Path         string
	SecurityVerify string
    AssociatedMSISDN string
    RemotePortS int
	debug          bool
}

// ipIsV6 returns true if LocalIP is IPv6.
func (c *SIPClient) ipIsV6() bool {
    ip := net.ParseIP(c.LocalIP)
    return ip != nil && ip.To4() == nil
}

// tcpNetwork returns "tcp6" for IPv6 and "tcp4" for IPv4.
func (c *SIPClient) tcpNetwork() string {
    if c.ipIsV6() { return "tcp6" }
    return "tcp4"
}

// udpNetwork returns "udp6" for IPv6 and "udp4" for IPv4.
func (c *SIPClient) udpNetwork() string {
    if c.ipIsV6() { return "udp6" }
    return "udp4"
}

// hostForSip returns host formatted for SIP header (with [..] for IPv6).
func (c *SIPClient) hostForSip() string {
    if c.ipIsV6() { return "[" + c.LocalIP + "]" }
    return c.LocalIP
}

// ShouldUseTCP returns true if Service-Route explicitly requests transport=tcp
func (c *SIPClient) ShouldUseTCP() bool {
    sr := strings.ToLower(strings.TrimSpace(c.ServiceRoute))
    if sr == "" {
        return false
    }
    // Service-Route may contain multiple URIs separated by commas
    return strings.Contains(sr, ";transport=tcp")
}

type SIPResponse struct {
	StatusCode   int
	StatusReason string
	Headers      map[string]string
	Body         string
	RawResponse  string
    headerValues map[string][]string
}

type AuthParams struct {
	Nonce          string
	Rand           string
	Autn           string
	SecurityServer string
	RemoteIP       string
	CSeq           int
	ServiceRoute   string
}

func NewSIPClient(localIP, remoteAddr string, debug bool) *SIPClient {
	return &SIPClient{
		LocalIP:    localIP,
		LocalPort:  5060,
		RemoteAddr: remoteAddr,
		CallID:     generateUUID(),
		Branch:     "z9hG4bK" + generateRandomString(37),
		Tag:        generateUUID(),
		ContactID:  generateUUID(),
		CSeq:       25396,
		debug:      debug,
	}
}

func (c *SIPClient) Connect() error {
	if c.debug {
		fmt.Printf("\n[*] Connecting to P-CSCF (TCP): %s\n", c.RemoteAddr)
	}

	laddr := &net.TCPAddr{IP: net.ParseIP(c.LocalIP)}
	d := net.Dialer{LocalAddr: laddr, Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
    conn, err := d.Dial(c.tcpNetwork(), c.RemoteAddr)
	if err != nil {
		return fmt.Errorf("error connecting to P-CSCF (TCP): %v", err)
	}
	tcp := conn.(*net.TCPConn)
	tcp.SetNoDelay(true)
	c.Conn = tcp

	if tcpAddr := tcp.LocalAddr().(*net.TCPAddr); tcpAddr != nil {
		c.LocalPort = tcpAddr.Port
		if c.debug {
			fmt.Printf("[+] TCP connection: %s -> %s\n", tcp.LocalAddr(), tcp.RemoteAddr())
		}
	}

	return nil
}

func (c *SIPClient) SendInitialRegister() error {
	if c.Conn == nil {
		if err := c.Connect(); err != nil {
			return err
		}
	}
	
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("REGISTER %s SIP/2.0\r\n", uri))
    sb.WriteString(fmt.Sprintf("Via: SIP/2.0/TCP %s:%d;rport;branch=%s;alias\r\n", c.hostForSip(), c.LocalPort, c.Branch))
	sb.WriteString(fmt.Sprintf("From: <sip:%s>;tag=%s\r\n", username, c.Tag))
	sb.WriteString(fmt.Sprintf("To: <sip:%s>\r\n", username))
	sb.WriteString(fmt.Sprintf("Call-ID: %s\r\n", c.CallID))
	sb.WriteString(fmt.Sprintf("CSeq: %d REGISTER\r\n", c.CSeq))
    sb.WriteString(fmt.Sprintf("Contact: <sip:%s@%s:%d>;+g.3gpp.srvcc-alert;+g.3gpp.mid-call;+g.3gpp.icsi-ref=\"urn%%3Aurn-7%%3A3gpp-service.ims.icsi.mmtel\";audio;+sip.instance=\"<urn:gsma:imei:%s>\";+g.3gpp.accesstype=\"wlan1\";+g.3gpp.smsip\r\n", c.ContactID, c.hostForSip(), c.LocalPort, imei))
	sb.WriteString("Expires: 600000\r\n")
	sb.WriteString("Allow: ACK,BYE,CANCEL,INFO,INVITE,MESSAGE,NOTIFY,OPTIONS,PRACK,REFER,UPDATE\r\n")
	sb.WriteString("Require: sec-agree\r\n")
	sb.WriteString("Proxy-Require: sec-agree\r\n")
	sb.WriteString("Supported: path, sec-agree, 100rel, replaces\r\n")
	sb.WriteString(fmt.Sprintf("Authorization: Digest uri=\"%s\",username=\"%s\",algorithm=AKAv1-MD5,response=\"\",realm=\"%s\",nonce=\"\"\r\n", uri, username, realm))
	// Предлагаем свои локальные SPI и локальные порты уже в первом REGISTER
	if initialLocalPortC == 0 { initialLocalPortC = c.LocalPort }
	if initialLocalPortS == 0 { initialLocalPortS = c.LocalPort + 1 }
	// Предложим варианты с шифрованием (aes-cbc) и без (null)
	sb.WriteString(fmt.Sprintf("Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d, ",
		initialLocalSpiC, initialLocalSpiS, initialLocalPortC, initialLocalPortS))
	sb.WriteString(fmt.Sprintf("ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d\r\n",
		initialLocalSpiC, initialLocalSpiS, initialLocalPortC, initialLocalPortS))

	sb.WriteString("Max-Forwards: 70\r\n")
	sb.WriteString("User-Agent: iOS/18.7 iPhone\r\n")
	sb.WriteString("Content-Length: 0\r\n")
	sb.WriteString("\r\n")
	
	message := sb.String()

	if c.debug {
		fmt.Println("\n=== Sending initial REGISTER ===")
		fmt.Print(message)
		fmt.Println("=== End of request ===\n")
	}
	
	// Отправляем данные
	n, err := c.Conn.Write([]byte(message))
	if err != nil {
		return fmt.Errorf("error sending: %v", err)
	}
	if c.debug {
		fmt.Printf("[+] Sent %d bytes\n", n)
	}
	
	return nil
}

func (c *SIPClient) SendAuthenticatedRegister(authParams *AuthParams, akaResponse string, secParams *SecurityParams, ipsecMgr *IPSecManager) error {
	// Увеличиваем CSeq как в наблюдаемом трафике
	c.CSeq = authParams.CSeq + 1
	// Новый branch для новой транзакции
	c.Branch = "z9hG4bK" + generateRandomString(37)
	
	// Определяем целевой secure порт от сервера (s-port)
	securePort := 65529
	cport := 65528
	if secParams != nil && secParams.PortS > 0 { securePort = secParams.PortS }
	if secParams != nil && secParams.PortC > 0 { cport = secParams.PortC }
	
	// Адрес хоста для secure TCP берём из Path (RemoteIP), иначе из RemoteAddr
	host, _, err := net.SplitHostPort(c.RemoteAddr)
	if err != nil {
		t := strings.Trim(c.RemoteAddr, "[]")
		if i := strings.LastIndex(t, ":"); i > 0 { host = t[:i] } else { host = t }
	}
	if authParams.RemoteIP != "" { host = authParams.RemoteIP }
	
	// Используем заранее выбранные локальные порты
	secureLocalPort := initialLocalPortC
	secureLocalPort2 := initialLocalPortS
	if secureLocalPort == 0 { secureLocalPort = 40000 }
	if secureLocalPort2 == 0 { secureLocalPort2 = 40001 }
	
	// Создаём 4 SA/4 policy как в Asterisk
	if ipsecMgr != nil && secParams != nil {
        if err := ipsecMgr.AddDualConnectionSA(
			secureLocalPort, secureLocalPort2,
			cport, securePort,
			uint32(secParams.LocalSpiC), uint32(secParams.LocalSpiS),
            uint32(secParams.SpiC), uint32(secParams.SpiS), secParams.Algorithm, secParams.EncAlgorithm,
		); err != nil {
			return fmt.Errorf("error AddDualConnectionSA: %v", err)
		}
	}

    if c.UDPConnC == nil {
        bindPortC := secureLocalPort // c-port = локальный порт TCP
        laddrC := &net.UDPAddr{IP: net.ParseIP(c.LocalIP), Port: bindPortC}
        udpConnC, err := net.ListenUDP(c.udpNetwork(), laddrC)
        if err != nil {
            return fmt.Errorf("error opening UDP c-port: %v", err)
        }
        c.UDPConnC = udpConnC
        if c.debug { fmt.Printf("[*] UDP bind c-port: %s\n", udpConnC.LocalAddr()) }
    }
    if c.UDPConnS == nil {
        // s-port = соседний порт (как в IPSec настройке), локально: LocalPort+1
        bindPortS := secureLocalPort2
        if initialLocalPortS != 0 { bindPortS = initialLocalPortS }
        laddrS := &net.UDPAddr{IP: net.ParseIP(c.LocalIP), Port: bindPortS}
        udpConnS, err := net.ListenUDP(c.udpNetwork(), laddrS)
        if err != nil {
            return fmt.Errorf("error opening UDP s-port: %v", err)
        }
        c.UDPConnS = udpConnS
        if c.debug { fmt.Printf("[*] UDP bind s-port: %s\n", udpConnS.LocalAddr()) }
    }
	
	remoteSecure := net.JoinHostPort(host, strconv.Itoa(securePort))
	if c.debug {
		fmt.Printf("[*] Creating secure TCP to %s\n", remoteSecure)
	}
	laddr := &net.TCPAddr{IP: net.ParseIP(c.LocalIP), Port: secureLocalPort}
    d := net.Dialer{LocalAddr: laddr, Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
    secureConn, err := d.Dial(c.tcpNetwork(), remoteSecure)
	if err != nil {
		return fmt.Errorf("error opening secure TCP: %v", err)
	}
	if tcpConn, ok := secureConn.(*net.TCPConn); ok { tcpConn.SetNoDelay(true) }
	
	// Открываем второй TCP к c-port (не обязательно)
	remoteC := net.JoinHostPort(host, strconv.Itoa(cport))
	laddr2 := &net.TCPAddr{IP: net.ParseIP(c.LocalIP), Port: secureLocalPort2}
    d2 := net.Dialer{LocalAddr: laddr2, Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
    connC, errC := d2.Dial(c.tcpNetwork(), remoteC)
	if errC == nil {
		if tcpConn2, ok := connC.(*net.TCPConn); ok { tcpConn2.SetNoDelay(true) }
		if c.debug {
			fmt.Printf("[*] Additional TCP to c-port: %s -> %s\n", connC.LocalAddr(), connC.RemoteAddr())
		}
	} else {
		if c.debug {
			fmt.Printf("[!] Error opening TCP to c-port: %v\n", errC)
		}
	}
	
	if addr := secureConn.LocalAddr().(*net.TCPAddr); addr != nil { c.LocalPort = addr.Port }
	if c.debug {
		fmt.Printf("[*] Re-REGISTER over TCP: %s -> %s\n", secureConn.LocalAddr(), secureConn.RemoteAddr())
	}
	
	// Формируем REGISTER
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("REGISTER %s SIP/2.0\r\n", uri))
    sb.WriteString(fmt.Sprintf("Via: SIP/2.0/TCP %s:%d;rport;branch=%s;alias\r\n", c.hostForSip(), c.LocalPort, c.Branch))
	sb.WriteString(fmt.Sprintf("From: <sip:%s>;tag=%s\r\n", username, c.Tag))
	sb.WriteString(fmt.Sprintf("To: <sip:%s>\r\n", username))
	sb.WriteString(fmt.Sprintf("Call-ID: %s\r\n", c.CallID))
	sb.WriteString(fmt.Sprintf("CSeq: %d REGISTER\r\n", c.CSeq))
    sb.WriteString(fmt.Sprintf("Contact: <sip:%s@%s:%d>;+g.3gpp.srvcc-alert;+g.3gpp.mid-call;+g.3gpp.icsi-ref=\"urn%%3Aurn-7%%3A3gpp-service.ims.icsi.mmtel\";audio;+sip.instance=\"<urn:gsma:imei:%s>\";+g.3gpp.accesstype=\"wlan1\";+g.3gpp.smsip\r\n", c.ContactID, c.hostForSip(), secureLocalPort2, imei))
	sb.WriteString("Expires: 600000\r\n")
	sb.WriteString("Allow: OPTIONS, REGISTER, SUBSCRIBE, NOTIFY, PUBLISH, INVITE, ACK, BYE, CANCEL, UPDATE, PRACK, REFER, INFO, MESSAGE\r\n")
	sb.WriteString("Require: sec-agree\r\n")
	sb.WriteString("Proxy-Require: sec-agree\r\n")
	sb.WriteString("Supported: path, sec-agree, 100rel, replaces\r\n")
	sb.WriteString("Max-Forwards: 70\r\n")
	//sb.WriteString("User-Agent: Asterisk PBX 20.7.0\r\n")
	sb.WriteString("User-Agent: iOS/18.7 iPhone\r\n")
	sb.WriteString("Connection: keep-alive\r\n")
	if authParams.ServiceRoute != "" { sb.WriteString(fmt.Sprintf("Route: %s\r\n", authParams.ServiceRoute)) }
	// Указываем локальные SPI и заранее выбранные локальные порты
	// Предложим варианты с шифрованием (aes-cbc) и без (null)
	sb.WriteString(fmt.Sprintf("Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d, ",
		secParams.LocalSpiC, secParams.LocalSpiS, secureLocalPort, secureLocalPort2))
	sb.WriteString(fmt.Sprintf("ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d\r\n",
		secParams.LocalSpiC, secParams.LocalSpiS, secureLocalPort, secureLocalPort2))
	sb.WriteString(fmt.Sprintf("Security-Verify: %s\r\n", authParams.SecurityServer))
	sb.WriteString("P-Access-Network-Info: IEEE-802.11; i-wlan-node-id=fffffffffffffff\r\n")
	sb.WriteString(fmt.Sprintf("Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", response=\"%s\", algorithm=AKAv1-MD5\r\n", username, realm, authParams.Nonce, uri, akaResponse))
	sb.WriteString("Content-Length: 0\r\n")
	sb.WriteString("\r\n")
	
	message := sb.String()
	
	if c.debug {
		fmt.Println("\n=== Sending authenticated REGISTER ===")
		fmt.Print(message)
		fmt.Println("=== End of request ===\n")
	}
	
	n, err := secureConn.Write([]byte(message))
	if err != nil { return fmt.Errorf("error sending over TCP: %v", err) }
	if c.debug {
		fmt.Printf("[+] Sent %d bytes over TCP\n", n)
	}
	c.Conn = secureConn
	return nil
}

// SendSubscribeReg отправляет SUBSCRIBE на событие регистрации (Event: reg)
func (c *SIPClient) SendSubscribeReg(expires int) error {
    useTCP := c.ShouldUseTCP()
	if expires <= 0 {
		expires = 600000
	}

	// Новый branch и CSeq для новой транзакции
	c.CSeq = 1
	c.Branch = "z9hG4bK" + generateRandomString(37)
	callID := generateUUID()
	fromTag := generateRandomString(10)

    // Формируем AoR из P-Associated-URI, если известен tel:+...
    newUsername := ""
    if c.AssociatedMSISDN != "" {
        dom := ""
        if parts := strings.Split(username, "@"); len(parts) > 1 { dom = parts[1] }
        newUsername = c.AssociatedMSISDN + "@" + dom
    } else {
        newUsername = username
    }

    // Определяем удалённый адрес и порты для UDP из активного TCP и Security-Verify
    var remoteIP net.IP
    var remotePortS int
    var remotePortC int
    if tcp, ok := c.Conn.(*net.TCPConn); ok {
        if ra, ok2 := tcp.RemoteAddr().(*net.TCPAddr); ok2 && ra != nil {
            remoteIP = ra.IP
            remotePortS = ra.Port
        }
    }
    if c.SecurityVerify != "" {
        reS := regexp.MustCompile(`port-s=(\d+)`)
        if m := reS.FindStringSubmatch(c.SecurityVerify); len(m) > 1 {
            if p, err := strconv.Atoi(m[1]); err == nil { remotePortS = p }
        }
        reC := regexp.MustCompile(`port-c=(\d+)`)
        if m := reC.FindStringSubmatch(c.SecurityVerify); len(m) > 1 {
            if p, err := strconv.Atoi(m[1]); err == nil { remotePortC = p }
        }
    }
    if remotePortC == 0 { remotePortC = remotePortS }
    raddrS := &net.UDPAddr{IP: remoteIP, Port: remotePortS}
	reqURI := fmt.Sprintf("sip:%s", newUsername)

	//c.CSeq = 1

    var sb strings.Builder
    sb.WriteString(fmt.Sprintf("SUBSCRIBE %s SIP/2.0\r\n", reqURI))
    if useTCP {
        sb.WriteString(fmt.Sprintf("Via: SIP/2.0/TCP %s:%d;rport;branch=%s;alias\r\n", c.hostForSip(), c.LocalPort, c.Branch))
    } else {
        // UDP path uses s-port for Via
        sb.WriteString(fmt.Sprintf("Via: SIP/2.0/UDP %s:%d;rport\r\n", c.hostForSip(), c.UDPConnS.LocalAddr().(*net.UDPAddr).Port))
    }
	sb.WriteString(fmt.Sprintf("From: <sip:%s>;tag=%s\r\n", newUsername, fromTag))
	sb.WriteString(fmt.Sprintf("To: <sip:%s>\r\n", newUsername))
	sb.WriteString(fmt.Sprintf("Call-ID: %s\r\n", callID))
	sb.WriteString(fmt.Sprintf("CSeq: %d SUBSCRIBE\r\n", c.CSeq))
    // Контакт с идентификатором инстанса устройства
    if useTCP {
        sb.WriteString(fmt.Sprintf("Contact: <sip:%s@%s:%d;transport=TCP>;+sip.instance=\"<urn:gsma:imei:%s>\"\r\n", c.ContactID, c.hostForSip(), c.LocalPort, imei))
    } else {
        sb.WriteString(fmt.Sprintf("Contact: <sip:%s@%s:%d;transport=UDP>;+sip.instance=\"<urn:gsma:imei:%s>\"\r\n", c.ContactID, c.hostForSip(), c.UDPConnS.LocalAddr().(*net.UDPAddr).Port, imei))
    }
	// Заголовки для подписки на регистр
	sb.WriteString(fmt.Sprintf("Expires: %d\r\n", expires))
	sb.WriteString("Event: reg\r\n")
	sb.WriteString("Accept: application/reginfo+xml\r\n")

	// Стандартные служебные заголовки/возможности
	sb.WriteString("Allow: ACK,BYE,CANCEL,INFO,INVITE,MESSAGE,NOTIFY,OPTIONS,PRACK,REFER,UPDATE\r\n")
	sb.WriteString("Require: sec-agree\r\n")
	sb.WriteString("Proxy-Require: sec-agree\r\n")
	sb.WriteString("Supported: path, sec-agree, 100rel, replaces\r\n")
	sb.WriteString("Max-Forwards: 70\r\n")
	sb.WriteString("User-Agent: iOS/18.7 iPhone\r\n")
	sb.WriteString("P-Access-Network-Info: IEEE-802.11; i-wlan-node-id=ffffffffffff\r\n")
	sb.WriteString(fmt.Sprintf("P-Preferred-Identity: sip:%s\r\n", newUsername))

    // Маршрутизация: приоритетен Service-Route (3GPP TS 24.229)
    if c.ServiceRoute != "" {
        sb.WriteString(fmt.Sprintf("Route: %s\r\n", c.ServiceRoute))
    } else {
        if remoteIP.To4() == nil {
            sb.WriteString(fmt.Sprintf("Route: <sip:[%s]:%d;lr>\r\n", remoteIP.String(), remotePortS))
        } else {
            sb.WriteString(fmt.Sprintf("Route: <sip:%s:%d;lr>\r\n", remoteIP.String(), remotePortS))
        }
    }

	// Передаём согласованные/предложенные параметры защиты
	portC := initialLocalPortC
	portS := initialLocalPortS
	if portC == 0 { portC = c.LocalPort }
	if portS == 0 { portS = c.LocalPort + 1 }
	//sb.WriteString(fmt.Sprintf("Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d\r\n", initialLocalSpiC, initialLocalSpiS, portC, portS))
	if c.SecurityVerify != "" {
		sb.WriteString(fmt.Sprintf("Security-Verify: %s\r\n", c.SecurityVerify))
	}

	sb.WriteString("Content-Length: 0\r\n\r\n")

	msg := sb.String()
	if c.debug {
		fmt.Println("\n=== Sending SUBSCRIBE (Event: reg) ===")
		fmt.Print(msg)
		fmt.Println("=== End of request ===\n")
	}

    if useTCP {
        if c.debug { fmt.Printf("[*] Sending SUBSCRIBE via TCP %s\n", c.Conn.RemoteAddr()) }
        if _, err := c.Conn.Write([]byte(msg)); err != nil { return fmt.Errorf("error sending SUBSCRIBE (tcp): %v", err) }
        return nil
    }
    // Отправляем по UDP: c->s
    if c.debug {
        fmt.Printf("[*] Sending SUBSCRIBE via UDP (c->s) %s -> %s\n", c.UDPConnC.LocalAddr(), raddrS)
    }
    if _, err := c.UDPConnC.WriteToUDP([]byte(msg), raddrS); err != nil {
        return fmt.Errorf("error sending SUBSCRIBE (c->s): %v", err)
    }
    return nil
}

func (c *SIPClient) ReadResponse() (*SIPResponse, error) {
	// Устанавливаем таймаут на чтение
	c.Conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	defer c.Conn.SetReadDeadline(time.Time{}) // Сбрасываем таймаут

	if c.debug {
		fmt.Println("[*] Waiting for response from server (timeout 30 sec)...")
	}

	// Если это UDP, читаем целый датаграм и парсим вручную
	if udp, ok := c.Conn.(*net.UDPConn); ok {
		buf := make([]byte, 8192)
		n, _, err := udp.ReadFromUDP(buf)
		if err != nil {
			return nil, fmt.Errorf("error reading UDP: %v", err)
		}
		data := string(buf[:n])
		lines := strings.Split(data, "\r\n")
		if len(lines) == 0 || !strings.HasPrefix(lines[0], "SIP/") {
			return nil, fmt.Errorf("invalid UDP response: %q", data)
		}
		parts := strings.Fields(lines[0])
		if len(parts) < 3 {
			return nil, fmt.Errorf("invalid status line: %s", lines[0])
		}
		statusCode, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, err
		}
        resp := &SIPResponse{StatusCode: statusCode, StatusReason: strings.Join(parts[2:], " "), Headers: make(map[string]string), RawResponse: lines[0] + "\r\n", headerValues: make(map[string][]string)}
        i := 1
        contentLength := 0
        lastKey := ""
        lastKeyLC := ""
		for ; i < len(lines); i++ {
			rawLine := lines[i]
			if strings.TrimSpace(rawLine) == "" {
				i++
				break
			}
			resp.RawResponse += rawLine + "\r\n"
            if len(rawLine) > 0 && (rawLine[0] == ' ' || rawLine[0] == '\t') && lastKey != "" {
				continued := strings.TrimSpace(rawLine)
				if prev, ok := resp.Headers[lastKey]; ok && prev != "" {
					resp.Headers[lastKey] = prev + " " + continued
				} else {
					resp.Headers[lastKey] = continued
				}
                if lastKeyLC != "" {
                    if vals, ok := resp.headerValues[lastKeyLC]; ok && len(vals) > 0 {
                        vals[len(vals)-1] = strings.TrimSpace(vals[len(vals)-1] + " " + continued)
                        resp.headerValues[lastKeyLC] = vals
                    }
                }
				continue
			}
			if idx := strings.Index(rawLine, ":"); idx > 0 {
				key := strings.TrimSpace(rawLine[:idx])
				val := strings.TrimSpace(rawLine[idx+1:])
				resp.Headers[key] = val
                lck := strings.ToLower(key)
                resp.headerValues[lck] = append(resp.headerValues[lck], val)
				lastKey = key
                lastKeyLC = lck
				if strings.ToLower(key) == "content-length" {
					contentLength, _ = strconv.Atoi(val)
				}
			}
		}
		if contentLength > 0 && i+contentLength <= len(data) {
			body := data[len(strings.Join(lines[:i], "\r\n"))+2:]
			resp.Body = body
			resp.RawResponse += body
		}
		if c.debug {
			fmt.Println("\n=== Received SIP response ===")
			fmt.Print(resp.RawResponse)
			fmt.Println("=== End of response ===\n")
		}
		return resp, nil
	}

	// TCP путь
	reader := bufio.NewReader(c.Conn)
	// Читаем статусную строку
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("error reading status line: %v", err)
	}
	
	parts := strings.Fields(statusLine)
	if len(parts) < 3 {
		return nil, fmt.Errorf("invalid status line format: %s", statusLine)
	}
	
	statusCode, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, err
	}
	
    response := &SIPResponse{
        StatusCode:   statusCode,
        StatusReason: strings.Join(parts[2:], " "),
        Headers:      make(map[string]string),
        RawResponse:  statusLine,
        headerValues: make(map[string][]string),
    }
	
	// Читаем заголовки (с поддержкой переноса строк)
    contentLength := 0
    lastKey := ""
    lastKeyLC := ""
	for {
		rawLine, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		response.RawResponse += rawLine
		trimmedLine := strings.TrimRight(rawLine, "\r\n")
		if strings.TrimSpace(trimmedLine) == "" {
			break
		}
        if len(trimmedLine) > 0 && (trimmedLine[0] == ' ' || trimmedLine[0] == '\t') && lastKey != "" {
			continued := strings.TrimSpace(trimmedLine)
			if prev, ok := response.Headers[lastKey]; ok && prev != "" {
				response.Headers[lastKey] = prev + " " + continued
			} else {
				response.Headers[lastKey] = continued
			}
            if lastKeyLC != "" {
                if vals, ok := response.headerValues[lastKeyLC]; ok && len(vals) > 0 {
                    vals[len(vals)-1] = strings.TrimSpace(vals[len(vals)-1] + " " + continued)
                    response.headerValues[lastKeyLC] = vals
                }
            }
			continue
		}
		colonIndex := strings.Index(trimmedLine, ":")
		if colonIndex > 0 {
			key := strings.TrimSpace(trimmedLine[:colonIndex])
			value := strings.TrimSpace(trimmedLine[colonIndex+1:])
			response.Headers[key] = value
            lck := strings.ToLower(key)
            response.headerValues[lck] = append(response.headerValues[lck], value)
			lastKey = key
            lastKeyLC = lck
			if strings.ToLower(key) == "content-length" {
				contentLength, _ = strconv.Atoi(value)
			}
		}
	}
	
	// Читаем тело, если есть
	if contentLength > 0 {
		body := make([]byte, contentLength)
		_, err := reader.Read(body)
		if err != nil {
			return nil, err
		}
		response.Body = string(body)
		response.RawResponse += response.Body
	}
	
	if c.debug {
		fmt.Println("\n=== Received SIP response ===")
		fmt.Print(response.RawResponse)
		fmt.Println("=== End of response ===\n")
	}
	
	return response, nil
}

// GetAll returns all header values for the given header name (case-insensitive).
func (r *SIPResponse) GetAll(name string) []string {
    if r == nil || r.headerValues == nil {
        return nil
    }
    return r.headerValues[strings.ToLower(name)]
}

func (c *SIPClient) ReadSIPMessage(timeout time.Duration) (string, error) {
	if timeout > 0 {
		c.Conn.SetReadDeadline(time.Now().Add(timeout))
	} else {
		c.Conn.SetReadDeadline(time.Time{})
	}
	reader := bufio.NewReader(c.Conn)
	// Читаем стартовую строку
	startLine, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	raw := startLine
	// Читаем заголовки
	contentLength := 0
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		raw += line
		trim := strings.TrimSpace(line)
		if trim == "" {
			break
		}
		if idx := strings.Index(trim, ":"); idx > 0 {
			key := strings.ToLower(strings.TrimSpace(trim[:idx]))
			val := strings.TrimSpace(trim[idx+1:])
			if key == "content-length" {
				if n, err := strconv.Atoi(val); err == nil {
					contentLength = n
				}
			}
		}
	}
	if contentLength > 0 {
		body := make([]byte, contentLength)
		if _, err := io.ReadFull(reader, body); err != nil {
			return "", err
		}
		raw += string(body)
	}
	return raw, nil
}

func (c *SIPClient) ReadSIPMessageBytes(timeout time.Duration) (string, map[string]string, []byte, error) {
    if timeout > 0 {
        c.Conn.SetReadDeadline(time.Now().Add(timeout))
    } else {
        c.Conn.SetReadDeadline(time.Time{})
    }
	reader := bufio.NewReader(c.Conn)
	startLine, err := reader.ReadString('\n')
	if err != nil {
		return "", nil, nil, err
	}
	raw := startLine
	headers := make(map[string]string)
	contentLength := 0
	lastKey := ""
	for {
		rawLine, err := reader.ReadString('\n')
		if err != nil {
			return "", nil, nil, err
		}
		raw += rawLine
		trimmedLine := strings.TrimRight(rawLine, "\r\n")
		if strings.TrimSpace(trimmedLine) == "" {
			break
		}
		if len(trimmedLine) > 0 && (trimmedLine[0] == ' ' || trimmedLine[0] == '\t') && lastKey != "" {
			cont := strings.TrimSpace(trimmedLine)
			headers[lastKey] = strings.TrimSpace(headers[lastKey] + " " + cont)
			continue
		}
		if idx := strings.Index(trimmedLine, ":"); idx > 0 {
			k := strings.ToLower(strings.TrimSpace(trimmedLine[:idx]))
			v := strings.TrimSpace(trimmedLine[idx+1:])
			headers[k] = v
			lastKey = k
			if k == "content-length" {
				if n, err := strconv.Atoi(v); err == nil { contentLength = n }
			}
		}
	}
	var body []byte
	if contentLength > 0 {
		body = make([]byte, contentLength)
		if _, err := io.ReadFull(reader, body); err != nil {
			return "", headers, nil, err
		}
	}
	return raw, headers, body, nil
}

// ReadSIPMessageBytesUDP читает одно SIP-сообщение из UDP сокета
func (c *SIPClient) ReadSIPMessageBytesUDP(timeout time.Duration) (string, map[string]string, []byte, error) {
    // Слушаем ответы на s-port
    if c.UDPConnS == nil {
        return "", nil, nil, fmt.Errorf("udp s-port is not initialized")
    }
    if timeout > 0 {
        c.UDPConnS.SetReadDeadline(time.Now().Add(timeout))
    } else {
        c.UDPConnS.SetReadDeadline(time.Time{})
    }
    buf := make([]byte, 65535)
    n, _, err := c.UDPConnS.ReadFromUDP(buf)
    if err != nil {
        return "", nil, nil, err
    }
    data := string(buf[:n])
    lines := strings.Split(data, "\r\n")
    if len(lines) == 0 {
        return "", nil, nil, fmt.Errorf("empty udp packet")
    }
    startLine := lines[0] + "\r\n"
    headers := make(map[string]string)
    contentLength := 0
    lastKey := ""
    i := 1
    for ; i < len(lines); i++ {
        rawLine := lines[i]
        if strings.TrimSpace(rawLine) == "" {
            i++
            break
        }
        trimmedLine := strings.TrimRight(rawLine, "\r\n")
        if len(trimmedLine) > 0 && (trimmedLine[0] == ' ' || trimmedLine[0] == '\t') && lastKey != "" {
            cont := strings.TrimSpace(trimmedLine)
            headers[lastKey] = strings.TrimSpace(headers[lastKey] + " " + cont)
            continue
        }
        if idx := strings.Index(trimmedLine, ":"); idx > 0 {
            k := strings.ToLower(strings.TrimSpace(trimmedLine[:idx]))
            v := strings.TrimSpace(trimmedLine[idx+1:])
            headers[k] = v
            lastKey = k
            if k == "content-length" {
                if n, err := strconv.Atoi(v); err == nil { contentLength = n }
            }
        }
    }
    var body []byte
    if contentLength > 0 {
        // Соберём остаток строк в одно тело
        rest := strings.Join(lines[i:], "\r\n")
        if len(rest) >= contentLength {
            body = []byte(rest[:contentLength])
        } else {
            body = []byte(rest)
        }
    }
    return startLine, headers, body, nil
}

// ReadSIPMessageBytesUDPFromC читает SIP-сообщение с UDP c-port
func (c *SIPClient) ReadSIPMessageBytesUDPFromC(timeout time.Duration) (string, map[string]string, []byte, error) {
    if c.UDPConnC == nil {
        return "", nil, nil, fmt.Errorf("udp c-port is not initialized")
    }
    if timeout > 0 {
        c.UDPConnC.SetReadDeadline(time.Now().Add(timeout))
    } else {
        c.UDPConnC.SetReadDeadline(time.Time{})
    }
    buf := make([]byte, 65535)
    n, ra, err := c.UDPConnC.ReadFromUDP(buf)
    if err != nil {
        return "", nil, nil, err
    }
    if c.debug {
        fmt.Printf("[*] UDP(c) recv %d bytes from %s\n", n, ra)
        fmt.Printf("RAW UDP(c): %s\n", string(buf[:n]))
    }
    data := string(buf[:n])
    lines := strings.Split(data, "\r\n")
    if len(lines) == 0 {
        return "", nil, nil, fmt.Errorf("empty udp packet")
    }
    startLine := lines[0] + "\r\n"
    headers := make(map[string]string)
    contentLength := 0
    lastKey := ""
    i := 1
    for ; i < len(lines); i++ {
        rawLine := lines[i]
        if strings.TrimSpace(rawLine) == "" {
            i++
            break
        }
        trimmedLine := strings.TrimRight(rawLine, "\r\n")
        if len(trimmedLine) > 0 && (trimmedLine[0] == ' ' || trimmedLine[0] == '\t') && lastKey != "" {
            cont := strings.TrimSpace(trimmedLine)
            headers[lastKey] = strings.TrimSpace(headers[lastKey] + " " + cont)
            continue
        }
        if idx := strings.Index(trimmedLine, ":"); idx > 0 {
            k := strings.ToLower(strings.TrimSpace(trimmedLine[:idx]))
            v := strings.TrimSpace(trimmedLine[idx+1:])
            headers[k] = v
            lastKey = k
            if k == "content-length" {
                if n, err := strconv.Atoi(v); err == nil { contentLength = n }
            }
        }
    }
    var body []byte
    if contentLength > 0 {
        rest := strings.Join(lines[i:], "\r\n")
        if len(rest) >= contentLength {
            body = []byte(rest[:contentLength])
        } else {
            body = []byte(rest)
        }
    }
    return startLine, headers, body, nil
}

// ParseExpires извлекает число из заголовка Expires
func ParseExpires(headers map[string]string) int {
    if headers == nil { return 0 }
    if v, ok := headers["expires"]; ok {
        v = strings.TrimSpace(v)
        if n, err := strconv.Atoi(v); err == nil { return n }
    }
    return 0
}


func (c *SIPClient) Send200OKForMessageUDP(headers map[string]string) error {
    // Если IMS требует TCP — используем общий TCP-ответчик
    if c.ShouldUseTCP() {
        return c.Send200OKForMessage(headers)
    }
	var remoteIP net.IP
    var remotePortS int
    var remotePortC int
    if tcp, ok := c.Conn.(*net.TCPConn); ok {
        if ra, ok2 := tcp.RemoteAddr().(*net.TCPAddr); ok2 && ra != nil {
            remoteIP = ra.IP
            remotePortS = ra.Port
        }
    }
    if c.SecurityVerify != "" {
        reS := regexp.MustCompile(`port-s=(\d+)`)
        if m := reS.FindStringSubmatch(c.SecurityVerify); len(m) > 1 {
            if p, err := strconv.Atoi(m[1]); err == nil { remotePortS = p }
        }
        reC := regexp.MustCompile(`port-c=(\d+)`)
        if m := reC.FindStringSubmatch(c.SecurityVerify); len(m) > 1 {
            if p, err := strconv.Atoi(m[1]); err == nil { remotePortC = p }
        }
    }
    if remotePortC == 0 { remotePortC = remotePortS }
    raddrS := &net.UDPAddr{IP: remoteIP, Port: remotePortS}

	via := headers["via"]
	from := headers["from"]
	to := headers["to"]
	callID := headers["call-id"]
	cseq := headers["cseq"]
	recordRoute := headers["record-route"]
	// Добавим tag в To, если отсутствует
	if !strings.Contains(strings.ToLower(to), "tag=") {
		to = to + ";tag=" + generateRandomString(8)
	}
	var sb strings.Builder
	sb.WriteString("SIP/2.0 200 OK\r\n")
	if via != "" {
		sb.WriteString("Via: ")
		sb.WriteString(via)
		sb.WriteString("\r\n")
	}
	if from != "" {
		sb.WriteString("From: ")
		sb.WriteString(from)
		sb.WriteString("\r\n")
	}
	if to != "" {
		sb.WriteString("To: ")
		sb.WriteString(to)
		sb.WriteString("\r\n")
	}
	if callID != "" {
		sb.WriteString("Call-ID: ")
		sb.WriteString(callID)
		sb.WriteString("\r\n")
	}
	if cseq != "" {
		sb.WriteString("CSeq: ")
		sb.WriteString(cseq)
		sb.WriteString("\r\n")
	}
    
	if recordRoute != "" {
		sb.WriteString("Record-Route: ")
		sb.WriteString(recordRoute)
		sb.WriteString("\r\n")
	}

	sb.WriteString("Allow: ACK,BYE,CANCEL,INFO,INVITE,MESSAGE,NOTIFY,OPTIONS,PRACK,REFER,UPDATE\r\n")
	sb.WriteString("Supported: path, 100rel, replaces\r\n")
	sb.WriteString("User-Agent: iOS/18.7 iPhone\r\n")
	sb.WriteString("P-Access-Network-Info: IEEE-802.11; i-wlan-node-id=ffffffffffff\r\n")

	sb.WriteString("Content-Length: 0\r\n\r\n")
	resp := sb.String()
	// Печать сырого ответа
	if c.debug {
		fmt.Println("\n=== Sending 200 OK on MESSAGE ===")
		fmt.Print(resp)
		fmt.Println("=== End of response ===\n")
	}

    if c.debug {
        fmt.Printf("[*] Sending 200 OK via UDP (c->s) %s -> %s\n", c.UDPConnC.LocalAddr(), raddrS)
    }
    if _, err := c.UDPConnC.WriteToUDP([]byte(resp), raddrS); err != nil {
        return fmt.Errorf("error sending 200 OK (c->s): %v", err)
    }
	return nil
}

func (c *SIPClient) Send200OKForMessage(headers map[string]string) error {
    // Если IMS просит UDP и у нас есть UDP сокеты — лучше отправить UDP-вариант
    if !c.ShouldUseTCP() && c.UDPConnC != nil {
        return c.Send200OKForMessageUDP(headers)
    }
	via := headers["via"]
	from := headers["from"]
	to := headers["to"]
	callID := headers["call-id"]
	cseq := headers["cseq"]
	// Добавим tag в To, если отсутствует
	if !strings.Contains(strings.ToLower(to), "tag=") {
		to = to + ";tag=" + generateRandomString(8)
	}
	var sb strings.Builder
	sb.WriteString("SIP/2.0 200 OK\r\n")
	if via != "" {
		sb.WriteString("Via: ")
		sb.WriteString(via)
		sb.WriteString("\r\n")
	}
	if from != "" {
		sb.WriteString("From: ")
		sb.WriteString(from)
		sb.WriteString("\r\n")
	}
	if to != "" {
		sb.WriteString("To: ")
		sb.WriteString(to)
		sb.WriteString("\r\n")
	}
	if callID != "" {
		sb.WriteString("Call-ID: ")
		sb.WriteString(callID)
		sb.WriteString("\r\n")
	}
	if cseq != "" {
		sb.WriteString("CSeq: ")
		sb.WriteString(cseq)
		sb.WriteString("\r\n")
	}
	// Добавим защищённые заголовки: Security-Client и Security-Verify
	sb.WriteString("Require: sec-agree\r\n")
	sb.WriteString("Proxy-Require: sec-agree\r\n")
	if initialLocalSpiC != 0 && initialLocalSpiS != 0 {
		portC := initialLocalPortC
		portS := initialLocalPortS
		if portC == 0 { portC = c.LocalPort }
		if portS == 0 { portS = c.LocalPort + 1 }
		// Передадим оба варианта (null и aes-cbc)
		sb.WriteString(fmt.Sprintf("Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d, ", initialLocalSpiC, initialLocalSpiS, portC, portS))
		sb.WriteString(fmt.Sprintf("ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d\r\n", initialLocalSpiC, initialLocalSpiS, portC, portS))
	}
	if c.SecurityVerify != "" {
		sb.WriteString("Security-Verify: ")
		sb.WriteString(c.SecurityVerify)
		sb.WriteString("\r\n")
	}
	sb.WriteString("Content-Length: 0\r\n\r\n")
	resp := sb.String()
	// Печать сырого ответа
	if c.debug {
		fmt.Println("\n=== Sending 200 OK on MESSAGE ===")
		fmt.Print(resp)
		fmt.Println("=== End of response ===\n")
	}
	_, err := c.Conn.Write([]byte(resp))
	return err
}

// ====== RP/TPDU ACK генерация и отправка SIP MESSAGE ======

func parseRpData(body []byte) (byte, []byte, error) {
    if len(body) < 3 {
        return 0, nil, fmt.Errorf("RPDU too short")
    }
    i := 0
    rpMt := body[i]
    _ = rpMt
    i++
    rpMr := body[i]
    i++
    // Пропускаем RP-DA
    if i >= len(body) { return 0, nil, fmt.Errorf("RP-DA missing") }
    daLen := int(body[i]); i++
    if i+daLen > len(body) { return 0, nil, fmt.Errorf("RP-DA length exceeded") }
    i += daLen
    // Пропускаем RP-OA
    if i >= len(body) { return 0, nil, fmt.Errorf("RP-OA missing") }
    oaLen := int(body[i]); i++
    if i+oaLen > len(body) { return 0, nil, fmt.Errorf("RP-OA length exceeded") }
    i += oaLen
    // RP-UD
    if i >= len(body) { return 0, nil, fmt.Errorf("RP-UD missing") }
    udLen := int(body[i]); i++
    if i+udLen > len(body) { return 0, nil, fmt.Errorf("RP-UD length exceeded") }
    tpdu := body[i : i+udLen]
    return rpMr, tpdu, nil
}

func buildDeliverReportTpduSuccess() []byte {
    return []byte{0x00, 0x00}
}

// buildRpAckSimple создает простое подтверждение RP-ACK.
func buildRpAck(rpMr byte) []byte {
    return []byte{0x02, rpMr, 0x41, 0x02, 0x00, 0x00}
}

func extractReqURI(startLine string) string {
    parts := strings.Fields(startLine)
    if len(parts) >= 2 { return parts[1] }
    return ""
}

func extractUriFromHeader(headerVal string) string {
    // Ищем <...>
    re := regexp.MustCompile(`<([^>]+)>`)
    if m := re.FindStringSubmatch(headerVal); len(m) > 1 {
        return m[1]
    }
    // иначе берём до ;
    if idx := strings.Index(headerVal, ";"); idx > 0 {
        return strings.TrimSpace(headerVal[:idx])
    }
    return strings.TrimSpace(headerVal)
}

func (c *SIPClient) SendSmsRpAck(reqURI string, headers map[string]string, originalCallID string, callID string, rp []byte) error {
    useTCP := c.ShouldUseTCP()
    // Подготовка заголовков
    from := fmt.Sprintf("<sip:%s>;tag=%s", username, generateRandomString(8))
	from = headers["to"]+";tag="+generateRandomString(8)
	from = strings.Replace(from, "user=phone", "", 1)


	toURI := extractUriFromHeader(headers["p-asserted-identity"])
    to := fmt.Sprintf("<%s>", toURI)


	var remoteIP net.IP
    var remotePortS int
    var remotePortC int
    if tcp, ok := c.Conn.(*net.TCPConn); ok {
        if ra, ok2 := tcp.RemoteAddr().(*net.TCPAddr); ok2 && ra != nil {
            remoteIP = ra.IP
            remotePortS = ra.Port
        }
    }
    if c.SecurityVerify != "" {
        reS := regexp.MustCompile(`port-s=(\d+)`)
        if m := reS.FindStringSubmatch(c.SecurityVerify); len(m) > 1 {
            if p, err := strconv.Atoi(m[1]); err == nil { remotePortS = p }
        }
        reC := regexp.MustCompile(`port-c=(\d+)`)
        if m := reC.FindStringSubmatch(c.SecurityVerify); len(m) > 1 {
            if p, err := strconv.Atoi(m[1]); err == nil { remotePortC = p }
        }
    }
    if remotePortC == 0 { remotePortC = remotePortS }
    raddrS := &net.UDPAddr{IP: remoteIP, Port: remotePortS}

    if tcp, ok := c.Conn.(*net.TCPConn); ok {
        if addr := tcp.LocalAddr().(*net.TCPAddr); addr != nil {
            c.LocalPort = addr.Port
        }
    }

    newUsername := ""
    if c.AssociatedMSISDN != "" {
        dom := ""
        if parts := strings.Split(username, "@"); len(parts) > 1 { dom = parts[1] }
        newUsername = c.AssociatedMSISDN + "@" + dom
    } else {
        newUsername = username
    }

	from = fmt.Sprintf("<sip:%s>;tag=%s", newUsername, generateRandomString(8))

    c.CSeq++
    c.Branch = "z9hG4bK" + generateRandomString(37)


    var sb strings.Builder
    sb.WriteString(fmt.Sprintf("MESSAGE %s SIP/2.0\r\n", toURI))
    if useTCP {
        sb.WriteString(fmt.Sprintf("Via: SIP/2.0/TCP [%s]:%d;rport;branch=%s;alias\r\n", c.LocalIP, c.LocalPort, c.Branch))
    } else {
        sb.WriteString(fmt.Sprintf("Via: SIP/2.0/UDP [%s]:%d;rport;branch=%s\r\n", c.LocalIP, c.UDPConnS.LocalAddr().(*net.UDPAddr).Port, c.Branch))
    }
    sb.WriteString(fmt.Sprintf("From: %s\r\n", from))
    sb.WriteString(fmt.Sprintf("To: %s\r\n", to))
    sb.WriteString(fmt.Sprintf("Call-ID: %s\r\n", callID))
	sb.WriteString(fmt.Sprintf("In-Reply-To: %s\r\n", originalCallID))
    sb.WriteString(fmt.Sprintf("CSeq: %d MESSAGE\r\n", c.CSeq))
    sb.WriteString("User-Agent: iOS/18.7 iPhone\r\n")
    sb.WriteString("Require: sec-agree\r\n")
    sb.WriteString("Proxy-Require: sec-agree\r\n")
	sb.WriteString("Max-Forwards: 70\r\n")
	sb.WriteString("Accept-Contact: *;+g.3gpp.smsip\r\n")
	sb.WriteString("Request-Disposition: no-fork\r\n")

	if c.ServiceRoute != "" {
        sb.WriteString(fmt.Sprintf("Route: %s\r\n", c.ServiceRoute))
    } else {
        if remoteIP.To4() == nil {
            sb.WriteString(fmt.Sprintf("Route: <sip:[%s]:%d;lr>\r\n", remoteIP.String(), remotePortS))
        } else {
            sb.WriteString(fmt.Sprintf("Route: <sip:%s:%d;lr>\r\n", remoteIP.String(), remotePortS))
        }
    }

	sb.WriteString("Supported: path, 100rel, replaces\r\n")

	sb.WriteString("Allow: ACK,BYE,CANCEL,INFO,INVITE,MESSAGE,NOTIFY,OPTIONS,PRACK,REFER,UPDATE\r\n")
	sb.WriteString(fmt.Sprintf("P-Preferred-Identity: sip:%s\r\n", newUsername))
	sb.WriteString("P-Access-Network-Info: IEEE-802.11;i-wlan-node-id=ffffffffffff\r\n")

    if c.SecurityVerify != "" {
        sb.WriteString(fmt.Sprintf("Security-Verify: %s\r\n", c.SecurityVerify))
    }
    sb.WriteString("Content-Type: application/vnd.3gpp.sms\r\n")
    sb.WriteString(fmt.Sprintf("Content-Length: %d\r\n\r\n", len(rp)))
    // Add rp (as []byte) to the message before sending
    msg := []byte(sb.String())
    msg = append(msg, rp...)

    // Печать и отправка
	if c.debug {
    	fmt.Println("\n=== Sending SIP MESSAGE (RP-ACK) ===")
		fmt.Print(string(msg))
		fmt.Println("=== End of request ===\n")
	}

    if useTCP {
        if _, err := c.Conn.Write(msg); err != nil { return err }
        return nil
    }
    if c.debug {
        fmt.Printf("[*] Sending RP-ACK via UDP (c->s) %s -> %s\n", c.UDPConnC.LocalAddr(), raddrS)
    }
    if _, err := c.UDPConnC.WriteToUDP(msg, raddrS); err != nil {
        return fmt.Errorf("error sending RP-ACK (c->s): %v", err)
    }
    return nil
}

// ====== Декодирование SMS (application/vnd.3gpp.sms) ======

type SmsDecoded struct {
    Text      string
    Sender    string
}

func decodeSms3gpp(body []byte) (*SmsDecoded, error) {
    if len(body) < 3 {
        return nil, fmt.Errorf("RPDU too short")
    }
    i := 0
    i++ // RP-message-type
    i++ // RP-message-reference

    // RP-DA
    if i >= len(body) { return nil, fmt.Errorf("RP-DA missing") }
    daLen := int(body[i]); i++
    if i+daLen > len(body) { return nil, fmt.Errorf("RP-DA length exceeded") }
    i += daLen

    // RP-OA
    if i >= len(body) { return nil, fmt.Errorf("RP-OA missing") }
    oaLen := int(body[i]); i++
    if i+oaLen > len(body) { return nil, fmt.Errorf("RP-OA length exceeded") }
    i += oaLen

    // RP-UD
    if i >= len(body) { return nil, fmt.Errorf("RP-UD missing") }
    udLen := int(body[i]); i++
    if i+udLen > len(body) { return nil, fmt.Errorf("RP-UD length exceeded") }
    tpdu := body[i : i+udLen]

    sender, text, err := decodeTpduDeliver(tpdu)
    if err != nil {
        return nil, err
    }

    return &SmsDecoded{
        Text:   text,
        Sender: sender,
    }, nil
}

// Декод TPDU Deliver
func decodeTpduDeliver(tpdu []byte) (string, string, error) {
	i := 0
	if len(tpdu) < 2 {
		return "", "", fmt.Errorf("TPDU too short")
	}

	// TP-MTI + флаги
	_ = tpdu[i]
	i++

	// TP-OA (Originating Address)
	oaLenDigits := int(tpdu[i]) // кол-во полубайт (digits)
	i++
	if i >= len(tpdu) {
		return "", "", fmt.Errorf("TP-OA incomplete")
	}
	oaType := tpdu[i]
	i++

	oaBytes := (oaLenDigits + 1) / 2
	if i+oaBytes > len(tpdu) {
		return "", "", fmt.Errorf("TP-OA length exceeded")
	}
	oaSemiOctets := tpdu[i : i+oaBytes]
	i += oaBytes

	// Переводим semi-octets в номер
	oaDigits := ""
	for _, b := range oaSemiOctets {
		hi := b & 0x0F
		lo := (b & 0xF0) >> 4
		oaDigits += strconv.Itoa(int(hi))
		if lo != 0x0F {
			oaDigits += strconv.Itoa(int(lo))
		}
	}
	if strings.HasPrefix(oaDigits, "0") && oaType == 0x91 {
		oaDigits = "+" + oaDigits
	}

	// TP-PID
	if i >= len(tpdu) {
		return "", "", fmt.Errorf("TP-PID missing")
	}
	i++

	// TP-DCS
	if i >= len(tpdu) {
		return "", "", fmt.Errorf("TP-DCS missing")
	}
	dcs := tpdu[i]
	i++

	// TP-SCTS (7 bytes)
	if i+7 > len(tpdu) {
		return "", "", fmt.Errorf("TP-SCTS missing")
	}
	i += 7

	// TP-UDL
	if i >= len(tpdu) {
		return "", "", fmt.Errorf("TP-UDL missing")
	}
	udl := int(tpdu[i])
	i++

	// TP-UD
	if i >= len(tpdu) {
		return "", "", fmt.Errorf("TP-UD missing")
	}

	var text string
	if dcs == 0x00 { // GSM 7-bit
		needed := (udl*7 + 7) / 8
		if i+needed > len(tpdu) {
			return "", "", fmt.Errorf("TP-UD length exceeded (need %d bytes, have %d)", needed, len(tpdu)-i)
		}
		textBytes := tpdu[i : i+needed]
		decoded, err := decode7bit(textBytes, udl)
		if err != nil {
			return "", "", err
		}
		text = decoded
	} else if dcs == 0x08 { // UCS2
		needed := udl
		if i+needed > len(tpdu) {
			return "", "", fmt.Errorf("TP-UD length exceeded (need %d bytes, have %d)", needed, len(tpdu)-i)
		}
		textBytes := tpdu[i : i+needed]
		runes := []rune{}
		for j := 0; j < len(textBytes); j += 2 {
			r := rune(textBytes[j])<<8 | rune(textBytes[j+1])
			runes = append(runes, r)
		}
		text = string(runes)
	} else {
		// fallback: просто hex
		needed := udl
		if i+needed > len(tpdu) {
			return "", "", fmt.Errorf("TP-UD length exceeded (need %d bytes, have %d)", needed, len(tpdu)-i)
		}
		textBytes := tpdu[i : i+needed]
		text = hex.EncodeToString(textBytes)
	}

	return oaDigits, text, nil
}

// GSM 7-bit unpacker
func decode7bit(data []byte, length int) (string, error) {
	var out []byte
	bits := 0
	cur := 0
	for i := 0; len(out) < length && i < len(data); i++ {
		cur |= int(data[i]) << bits
		bits += 8
		for bits >= 7 && len(out) < length {
			out = append(out, byte(cur&0x7F))
			cur >>= 7
			bits -= 7
		}
	}
	return string(out), nil
}


func decodeSemiOctetAddress(addr []byte, digits int) string {
    var sb strings.Builder
    for _, b := range addr {
        low := b & 0x0F
        high := (b & 0xF0) >> 4
        sb.WriteByte("0123456789ABCDEF"[low])
        if len(sb.String()) < digits {
            sb.WriteByte("0123456789ABCDEF"[high])
        }
    }
    return sb.String()[:digits]
}

func decodeBcdNumber(b []byte, digits int, toa byte) string {
	var sb strings.Builder
	if (toa & 0x70) == 0x10 { sb.WriteByte('+') }
	n := 0
	for i := 0; i < len(b) && n < digits; i++ {
		lo := b[i] & 0x0F
		hi := (b[i] >> 4) & 0x0F
		sb.WriteByte(nibbleToChar(lo)); n++
		if n < digits && hi != 0x0F { sb.WriteByte(nibbleToChar(hi)); n++ }
	}
	return sb.String()
}

func nibbleToChar(n byte) byte {
	if n <= 9 { return '0' + n }
	return '0'
}

func decodeGsm7(data []byte, septets int, bitSkip int) string {
	var out []rune
	bitPos := bitSkip
	for s := 0; s < septets; s++ {
		byteIdx := bitPos / 8
		shift := uint(bitPos % 8)
		var val int
		if byteIdx < len(data) {
			val = int((data[byteIdx] >> shift) & 0x7F)
		}
		if shift > 1 && byteIdx+1 < len(data) {
			val |= int(data[byteIdx+1]) << (8 - shift)
			val &= 0x7F
		}
		r := gsm7bitToRune(byte(val))
		out = append(out, r)
		bitPos += 7
	}
	return string(out)
}

func gsm7bitToRune(v byte) rune {
	switch v {
	case 0x00: return '@'
	case 0x01: return '£'
	case 0x02: return '$'
	case 0x03: return '¥'
	case 0x04: return 'è'
	case 0x05: return 'é'
	case 0x06: return 'ù'
	case 0x07: return 'ì'
	case 0x08: return 'ò'
	case 0x09: return 'Ç'
	case 0x0A: return '\n'
	case 0x0B: return 'Ø'
	case 0x0C: return 'ø'
	case 0x0D: return '\r'
	case 0x0E: return 'Å'
	case 0x0F: return 'å'
	case 0x10: return 'Δ'
	case 0x11: return '_'
	case 0x12: return 'Φ'
	case 0x13: return 'Γ'
	case 0x14: return 'Λ'
	case 0x15: return 'Ω'
	case 0x16: return 'Π'
	case 0x17: return 'Ψ'
	case 0x18: return 'Σ'
	case 0x19: return 'Θ'
	case 0x1A: return 'Ξ'
	case 0x1B: return ' ' // ESC — skip extension
	case 0x1C: return 'Æ'
	case 0x1D: return 'æ'
	case 0x1E: return 'ß'
	case 0x1F: return 'É'
	case 0x24: return '¤'
	case 0x40: return '¡'
	case 0x5B: return 'Ä'
	case 0x5C: return 'Ö'
	case 0x5D: return 'Ñ'
	case 0x5E: return 'Ü'
	case 0x5F: return '§'
	case 0x60: return '¿'
	case 0x7B: return 'ä'
	case 0x7C: return 'ö'
	case 0x7D: return 'ñ'
	case 0x7E: return 'ü'
	case 0x7F: return 'à'
	default:
		if v >= 32 && v <= 126 { return rune(v) }
		return rune('?')
	}
}

func Parse401Response(response *SIPResponse, debug bool) (*AuthParams, error) {
	params := &AuthParams{}
	
	if debug {
		fmt.Println("\n[*] Parsing 401 response headers:")
	}
	for key, value := range response.Headers {
		if debug {
			fmt.Printf("  %s: %s\n", key, value)
		}
	}
	
	// Parse nonce from WWW-Authenticate
	if auth, ok := response.Headers["WWW-Authenticate"]; ok {
		re := regexp.MustCompile(`nonce="([^"]+)"`)
		if matches := re.FindStringSubmatch(auth); len(matches) > 1 {
			params.Nonce = matches[1]
			
			// Decode nonce for RAND and AUTN
			nonceBin, err := base64.StdEncoding.DecodeString(params.Nonce)
			if err != nil {
				return nil, err
			}
			
			if len(nonceBin) >= 32 {
				params.Rand = hex.EncodeToString(nonceBin[:16])
				params.Autn = hex.EncodeToString(nonceBin[16:32])
			}
		}
	}
	
	// Parse Security-Server
	if secServer, ok := response.Headers["Security-Server"]; ok {
		params.SecurityServer = secServer
	}
	
	// Парсим CSeq
	if cseq, ok := response.Headers["CSeq"]; ok {
		parts := strings.Fields(cseq)
		if len(parts) > 0 {
			params.CSeq, _ = strconv.Atoi(parts[0])
		}
	}
	
    // Парсим Path для получения удалённого IP (IPv6 и IPv4)
    if path, ok := response.Headers["Path"]; ok {
        re6 := regexp.MustCompile(`sip:\[([0-9A-Fa-f:]+)\]`)
        re4 := regexp.MustCompile(`sip:([0-9]{1,3}(?:\.[0-9]{1,3}){3})`)
        if m := re6.FindStringSubmatch(path); len(m) > 1 {
            params.RemoteIP = m[1]
        } else if m := re4.FindStringSubmatch(path); len(m) > 1 {
            params.RemoteIP = m[1]
        }
    }
	// Сохраним Service-Route (для Route)
	if sr, ok := response.Headers["Service-Route"]; ok {
		params.ServiceRoute = sr
	}
	
	return params, nil
}

func generateUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func generateRandomString(length int) string {
	b := make([]byte, length)
	rand.Read(b)
	return hex.EncodeToString(b)[:length]
}
