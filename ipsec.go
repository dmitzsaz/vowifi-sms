package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type IPSecManager struct {
	LocalIP       string
	RemoteIP      string
	IKHex         string // Сохраняем IK ключ для дополнительных SA
    CKHex         string // Сохраняем CK ключ для шифрования ESP
	ProposedLocalSpiC int
	ProposedLocalSpiS int
	// pcap
	CaptureCmd    *exec.Cmd
	CaptureFile   string
	debug         bool
}

type SecurityParams struct {
	Algorithm string
	EncAlgorithm string
	SpiC      int
	SpiS      int
	PortC     int
	PortS     int
	LocalSpiC int
	LocalSpiS int
}

func NewIPSecManager(localIP, remoteIP string, debug bool) *IPSecManager {
	// Убираем квадратные скобки из IP адресов
	localIP = strings.Trim(localIP, "[]")
	remoteIP = strings.Trim(remoteIP, "[]")
	
	// Приводим IPv6 адреса к нижнему регистру
	localIP = strings.ToLower(localIP)
	remoteIP = strings.ToLower(remoteIP)
	
	if debug {
		fmt.Printf("[*] IPSecManager created:\n")
		fmt.Printf("    Local IP: %s\n", localIP)
		fmt.Printf("    Remote IP: %s\n", remoteIP)
	}
	
	return &IPSecManager{
		LocalIP:  localIP,
		RemoteIP: remoteIP,
		IKHex:    "", // Будет установлен в SetupIPSec
		debug:    debug,
	}
}

func (i *IPSecManager) SetupIPSec(ikHex string, ckHex string, securityServer string) (*SecurityParams, error) {
	// Сохраняем IK ключ для дальнейшего использования
	i.IKHex = ikHex
    i.CKHex = ckHex
	
	// Парсим параметры Security-Server
	params, err := ParseSecurityServer(securityServer)
	if err != nil {
		return nil, fmt.Errorf("error parsing Security-Server: %v", err)
	}
	
	// Очищаем существующие политики и состояния (чистая база)
	if i.debug {
		fmt.Println("[+] Clearing existing IPSec policies...")
	}

    fam := "-6"
    if net.ParseIP(i.LocalIP) != nil && net.ParseIP(i.LocalIP).To4() != nil { fam = "-4" }
    exec.Command("ip", fam, "xfrm", "policy", "deleteall").Run()
    exec.Command("ip", fam, "xfrm", "state", "deleteall").Run()

	
	// Подготавливаем ключ - паддинг до 20 байт
	if strings.HasPrefix(ikHex, "0x") {
		ikHex = ikHex[2:]
	}
	
	keyBytes, err := hex.DecodeString(ikHex)
	if err != nil {
		return nil, fmt.Errorf("error decoding IK: %v", err)
	}
	
	// Паддинг до 20 байт нулями
	if len(keyBytes) < 20 {
		padding := make([]byte, 20-len(keyBytes))
		keyBytes = append(keyBytes, padding...)
	}
	
    // Преобразуем название алгоритма для ip xfrm (для дальнейшего использования)
	switch params.Algorithm {
	case "hmac-sha-1-96":
		// ok
	case "hmac-md5-96":
		// ok
	default:
		params.Algorithm = "hmac-sha-1-96"
	}
	
	// Используем предложенные UE локальные SPI, если заданы
	if i.ProposedLocalSpiC != 0 && i.ProposedLocalSpiS != 0 {
		params.LocalSpiC = i.ProposedLocalSpiC
		params.LocalSpiS = i.ProposedLocalSpiS
	} else {
		// fallback: сгенерируем случайные
		var b [4]byte
		rand.Read(b[:])
		params.LocalSpiC = int(binary.BigEndian.Uint32(b[:]))
		rand.Read(b[:])
		params.LocalSpiS = int(binary.BigEndian.Uint32(b[:]))
	}
	
    if i.debug {
        fmt.Printf("[+] Parameters IPSec: remote spi-c=%d spi-s=%d port-c=%d port-s=%d alg=%s ealg=%s\n", params.SpiC, params.SpiS, params.PortC, params.PortS, params.Algorithm, params.EncAlgorithm)
		fmt.Printf("[+] Local SPI: c=%d s=%d\n", params.LocalSpiC, params.LocalSpiS)
	}
	
	return params, nil
}

// AddConnectionSA добавляет SA и политику для конкретного соединения (как в Asterisk)
func (i *IPSecManager) AddConnectionSA(localPort, remotePort int, localSpiC, localSpiS, remoteSpiC, remoteSpiS uint32, authAlg string, encAlg string) error {
	// Используем сохранённый IK ключ
	ikHex := i.IKHex
	if strings.HasPrefix(ikHex, "0x") {
		ikHex = ikHex[2:]
	}
	
	keyBytes, err := hex.DecodeString(ikHex)
	if err != nil {
		return fmt.Errorf("error decoding IK: %v", err)
	}
	
	// Паддинг до 20 байт
	if len(keyBytes) < 20 {
		padding := make([]byte, 20-len(keyBytes))
		keyBytes = append(keyBytes, padding...)
	}
	
    keyHexWithPrefix := "0x" + hex.EncodeToString(keyBytes)

    // Подготовим параметры шифрования по CK
    ckHex := i.CKHex
    if strings.HasPrefix(ckHex, "0x") { ckHex = ckHex[2:] }
    ckBytes, _ := hex.DecodeString(ckHex)
    encAlgo := "cipher_null"
    encKey := ""
    switch strings.ToLower(strings.TrimSpace(encAlg)) {
    case "aes-cbc", "cbc(aes)":
        // AES-128
        encAlgo = "cbc(aes)"
        encKey = "0x" + hex.EncodeToString(ckBytes)
    case "des-ede3-cbc", "3des-cbc", "cbc(des3_ede)":
        // 3DES: ожидает 24 байта. Допаддим/обрежем CK
        encAlgo = "cbc(des3_ede)"
        encKey = "0x" + hex.EncodeToString(ckBytes)
    default:
        encAlgo = "cipher_null"
        encKey = ""
    }
	
	// Преобразуем алгоритм
	switch authAlg {
	case "hmac-sha-1-96":
		authAlg = "hmac(sha1)"
	case "hmac-md5-96":
		authAlg = "hmac(md5)"
	default:
		authAlg = "hmac(sha1)"
	}
	
	if i.debug {
		fmt.Printf("[*] Adding SA for connection %s:%d -> %s:%d\n", i.LocalIP, localPort, i.RemoteIP, remotePort)
	}
	
	// Очищаем существующие SA/SP перед созданием новых для чистоты
	if i.debug {
		fmt.Printf("[*] Clearing old SA/SP...\n")
	}
	fam := "-6"
	if net.ParseIP(i.LocalIP) != nil && net.ParseIP(i.LocalIP).To4() != nil { fam = "-4" }
	exec.Command("ip", fam, "xfrm", "policy", "deleteall").Run()
	exec.Command("ip", fam, "xfrm", "state", "deleteall").Run()
	
	// SA #1 (OUT): local -> remote (secure port), используем ЛОКАЛЬНЫЙ SPI-C
	cmd := exec.Command("ip", fam, "xfrm", "state", "add",
		"src", i.LocalIP,
		"dst", i.RemoteIP,
		"proto", "esp",
		"spi", fmt.Sprintf("0x%x", localSpiC),
		"reqid", strconv.Itoa(int(localSpiC)),
		"mode", "transport",
		"sel", "src", i.LocalIP, "dst", i.RemoteIP,
		"sport", strconv.Itoa(localPort), "dport", strconv.Itoa(remotePort),
		"auth", authAlg, keyHexWithPrefix,
        "enc", encAlgo, encKey)
	
	fmt.Printf("[*] SA #1 OUT (local:%d -> remote:%d spi=0x%x): %s\n", localPort, remotePort, localSpiC, strings.Join(cmd.Args, " "))
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating SA #1: %v, output: %s", err, output)
	}
	
	// SA #2 (IN): remote -> local (secure port), используем УДАЛЁННЫЙ SPI-S
	cmd = exec.Command("ip", fam, "xfrm", "state", "add",
		"src", i.RemoteIP,
		"dst", i.LocalIP,
		"proto", "esp",
		"spi", fmt.Sprintf("0x%x", remoteSpiS),
		"reqid", strconv.Itoa(int(remoteSpiS)),
		"mode", "transport",
		"sel", "src", i.RemoteIP, "dst", i.LocalIP,
		"sport", strconv.Itoa(remotePort), "dport", strconv.Itoa(localPort),
		"auth", authAlg, keyHexWithPrefix,
        "enc", encAlgo, encKey)
	
	fmt.Printf("[*] SA #2 IN (remote:%d -> local:%d spi=0x%x): %s\n", remotePort, localPort, remoteSpiS, strings.Join(cmd.Args, " "))
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating SA #2: %v, output: %s", err, output)
	}
	
	// Policy #1: OUT (local -> remote:secure)
	cmd = exec.Command("ip", fam, "xfrm", "policy", "add",
		"src", i.LocalIP,
		"dst", i.RemoteIP,
		"sport", strconv.Itoa(localPort),
		"dport", strconv.Itoa(remotePort),
		"dir", "out",
		"priority", "2340",
		"tmpl", "src", i.LocalIP, "dst", i.RemoteIP,
		"proto", "esp", "reqid", strconv.Itoa(int(localSpiC)), "mode", "transport")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating policy #1: %v, output: %s", err, output)
	}
	
	// Policy #2: IN (remote:secure -> local)
	cmd = exec.Command("ip", fam, "xfrm", "policy", "add",
		"src", i.RemoteIP,
		"dst", i.LocalIP,
		"sport", strconv.Itoa(remotePort),
		"dport", strconv.Itoa(localPort),
		"dir", "in",
		"priority", "2340",
		"tmpl", "src", i.RemoteIP, "dst", i.LocalIP,
		"proto", "esp", "reqid", strconv.Itoa(int(remoteSpiS)), "mode", "transport")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating policy #2: %v, output: %s", err, output)
	}
	
	if i.debug {
		fmt.Printf("[+] SA and policies for connection %d->%d added\n", localPort, remotePort)
	}
	return nil
}

// AddDualConnectionSA создаёт 4 SA и 4 политики для двух потоков:
// 1) localPortC -> remote portS (OUT: remoteSpiS, IN: localSpiC)
// 2) localPortS -> remote portC (OUT: remoteSpiC, IN: localSpiS)
func (i *IPSecManager) AddDualConnectionSA(localPortC, localPortS, remotePortC, remotePortS int, localSpiC, localSpiS, remoteSpiC, remoteSpiS uint32, authAlg string, encAlg string) error {
	// Преобразуем алгоритм
	switch authAlg {
	case "hmac-sha-1-96":
		authAlg = "hmac(sha1)"
	case "hmac-md5-96":
		authAlg = "hmac(md5)"
	default:
		authAlg = "hmac(sha1)"
	}

	// Подготовка IK
	ikHex := i.IKHex
	if strings.HasPrefix(ikHex, "0x") {
		ikHex = ikHex[2:]
	}
	keyBytes, err := hex.DecodeString(ikHex)
	if err != nil {
		return fmt.Errorf("error decoding IK: %v", err)
	}
	if len(keyBytes) < 20 {
		padding := make([]byte, 20-len(keyBytes))
		keyBytes = append(keyBytes, padding...)
	}
    keyHexWithPrefix := "0x" + hex.EncodeToString(keyBytes)

    // Настраиваем параметры шифрования из CK
    ckHex := i.CKHex
    if strings.HasPrefix(ckHex, "0x") { ckHex = ckHex[2:] }
    ckBytes, _ := hex.DecodeString(ckHex)
    encAlgo := "cipher_null"
    encKey := ""
    switch strings.ToLower(strings.TrimSpace(encAlg)) {
    case "aes-cbc", "cbc(aes)":
        encAlgo = "cbc(aes)"
        encKey = "0x" + hex.EncodeToString(ckBytes)
    case "des-ede3-cbc", "3des-cbc", "cbc(des3_ede)":
        encAlgo = "cbc(des3_ede)"
        encKey = "0x" + hex.EncodeToString(ckBytes)
    default:
        encAlgo = "cipher_null"
        encKey = ""
    }

	if i.debug {
		fmt.Printf("[*] Adding 4 SA/4 policy: C:%d/S:%d -> c:%d/s:%d\n", localPortC, localPortS, remotePortC, remotePortS)
	}

	// Определяем семейство адресов для ip xfrm (-6 или -4)
	fam := "-6"
	if net.ParseIP(i.LocalIP) != nil && net.ParseIP(i.LocalIP).To4() != nil {
		fam = "-4"
	}

	// Поток 1: localPortC -> s-port (OUT uses remoteSpiS, IN uses localSpiC)
	// OUT state
    cmd := exec.Command("ip", fam, "xfrm", "state", "add",
		"src", i.LocalIP,
		"dst", i.RemoteIP,
		"proto", "esp",
		"spi", fmt.Sprintf("0x%x", remoteSpiS),
		"reqid", strconv.Itoa(int(remoteSpiS)),
		"mode", "transport",
		"replay-window", "32",
		"sel", "src", i.LocalIP, "dst", i.RemoteIP,
		"sport", strconv.Itoa(localPortC), "dport", strconv.Itoa(remotePortS),
		"auth", authAlg, keyHexWithPrefix,
        "enc", encAlgo, encKey)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating OUT state (C->s): %v, output: %s", err, output)
	}
	// IN state
    cmd = exec.Command("ip", fam, "xfrm", "state", "add",
		"src", i.RemoteIP,
		"dst", i.LocalIP,
		"proto", "esp",
		"spi", fmt.Sprintf("0x%x", localSpiC),
		"reqid", strconv.Itoa(int(localSpiC)),
		"mode", "transport",
		"replay-window", "32",
		"sel", "src", i.RemoteIP, "dst", i.LocalIP,
		"sport", strconv.Itoa(remotePortS), "dport", strconv.Itoa(localPortC),
		"auth", authAlg, keyHexWithPrefix,
        "enc", encAlgo, encKey)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating IN state (s->C): %v, output: %s", err, output)
	}
	// OUT policy
    cmd = exec.Command("ip", fam, "xfrm", "policy", "add",
		"src", i.LocalIP,
		"dst", i.RemoteIP,
		"sport", strconv.Itoa(localPortC),
		"dport", strconv.Itoa(remotePortS),
		"dir", "out",
		"priority", "2342",
		"tmpl", "src", i.LocalIP, "dst", i.RemoteIP,
		"proto", "esp", "reqid", strconv.Itoa(int(remoteSpiS)), "mode", "transport")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating OUT policy (C->s): %v, output: %s", err, output)
	}
	// IN policy
    cmd = exec.Command("ip", fam, "xfrm", "policy", "add",
		"src", i.RemoteIP,
		"dst", i.LocalIP,
		"sport", strconv.Itoa(remotePortS),
		"dport", strconv.Itoa(localPortC),
		"dir", "in",
		"priority", "2342",
		"tmpl", "src", i.RemoteIP, "dst", i.LocalIP,
		"proto", "esp", "reqid", strconv.Itoa(int(localSpiC)), "mode", "transport")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating IN policy (s->C): %v, output: %s", err, output)
	}

	// Поток 2: localPortS -> c-port (OUT uses remoteSpiC, IN uses localSpiS)
	// OUT state
    cmd = exec.Command("ip", fam, "xfrm", "state", "add",
		"src", i.LocalIP,
		"dst", i.RemoteIP,
		"proto", "esp",
		"spi", fmt.Sprintf("0x%x", remoteSpiC),
		"reqid", strconv.Itoa(int(remoteSpiC)),
		"mode", "transport",
		"replay-window", "32",
		"sel", "src", i.LocalIP, "dst", i.RemoteIP,
		"sport", strconv.Itoa(localPortS), "dport", strconv.Itoa(remotePortC),
		"auth", authAlg, keyHexWithPrefix,
        "enc", encAlgo, encKey)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating OUT state (S->c): %v, output: %s", err, output)
	}
	// IN state
    cmd = exec.Command("ip", fam, "xfrm", "state", "add",
		"src", i.RemoteIP,
		"dst", i.LocalIP,
		"proto", "esp",
		"spi", fmt.Sprintf("0x%x", localSpiS),
		"reqid", strconv.Itoa(int(localSpiS)),
		"mode", "transport",
		"replay-window", "32",
		"sel", "src", i.RemoteIP, "dst", i.LocalIP,
		"sport", strconv.Itoa(remotePortC), "dport", strconv.Itoa(localPortS),
		"auth", authAlg, keyHexWithPrefix,
        "enc", encAlgo, encKey)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating IN state (c->S): %v, output: %s", err, output)
	}
	// OUT policy
    cmd = exec.Command("ip", fam, "xfrm", "policy", "add",
		"src", i.LocalIP,
		"dst", i.RemoteIP,
		"sport", strconv.Itoa(localPortS),
		"dport", strconv.Itoa(remotePortC),
		"dir", "out",
		"priority", "2342",
		"tmpl", "src", i.LocalIP, "dst", i.RemoteIP,
		"proto", "esp", "reqid", strconv.Itoa(int(remoteSpiC)), "mode", "transport")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating OUT policy (S->c): %v, output: %s", err, output)
	}
	// IN policy
    cmd = exec.Command("ip", fam, "xfrm", "policy", "add",
		"src", i.RemoteIP,
		"dst", i.LocalIP,
		"sport", strconv.Itoa(remotePortC),
		"dport", strconv.Itoa(localPortS),
		"dir", "in",
		"priority", "2342",
		"tmpl", "src", i.RemoteIP, "dst", i.LocalIP,
		"proto", "esp", "reqid", strconv.Itoa(int(localSpiS)), "mode", "transport")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating IN policy (c->S): %v, output: %s", err, output)
	}

	if i.debug {
		fmt.Println("[+] 4 SA/4 policy applied")
	}

	// Запускаем tcpdump для записи ESP-трафика в pcap (если ещё не запущен)
	if i.CaptureCmd == nil && i.debug {
		// ищем tcpdump в PATH
		path, err := exec.LookPath("tcpdump")
		if err != nil {
			fmt.Println("[!] tcpdump not found in $PATH — pcap capture disabled")
			return nil
		}
		fname := fmt.Sprintf("ipsec_%d_%d_%s.pcap", remotePortC, remotePortS, time.Now().Format("20060102_150405"))
		i.CaptureFile = fname
		// Фильтр: IPv6 (ESP proto 50 ИЛИ UDP) к/от удалённого адреса
		i.CaptureCmd = exec.Command(path, "-i", "any", "-s", "0", "-w", fname, "ip6", "and", "host", i.RemoteIP)
		if err := i.CaptureCmd.Start(); err != nil {
			fmt.Printf("[!] Error starting tcpdump: %v\n", err)
			i.CaptureCmd = nil
		} else {
			fmt.Printf("[+] ESP-traffic capture enabled: file %s\n", fname)
		}
	} else {
		if i.debug {
			fmt.Printf("[*] ESP capture already active: %s\n", i.CaptureFile)
		}
	}

	return nil
}

func ParseSecurityServer(header string) (*SecurityParams, error) {
	reBlock := regexp.MustCompile(`ipsec-3gpp\s*;\s*([^,]+)`)
	blocks := reBlock.FindAllStringSubmatch(header, -1)
	if len(blocks) == 0 {
		return nil, fmt.Errorf("ipsec-3gpp parameters not found")
	}

	reQ := regexp.MustCompile(`q=([0-9.]+)`)
	reAlg := regexp.MustCompile(`alg=([^;]+)`)   // hmac-sha-1-96 | hmac-md5-96
	reEalg := regexp.MustCompile(`ealg=([^;]+)`) // null | aes-cbc | des-ede3-cbc
	reSpiC := regexp.MustCompile(`spi-c=([0-9]+)`)
	reSpiS := regexp.MustCompile(`spi-s=([0-9]+)`)
	rePortC := regexp.MustCompile(`port-c=([0-9]+)`)
	rePortS := regexp.MustCompile(`port-s=([0-9]+)`)

    bestQ := -1.0
    bestAlg := ""
    bestEalg := ""
    bestSpiC, bestSpiS, bestPortC, bestPortS := 0, 0, 0, 0

	for _, m := range blocks {
		s := m[1]
		q := 1.0
		if mq := reQ.FindStringSubmatch(s); len(mq) > 1 {
			if v, err := strconv.ParseFloat(mq[1], 64); err == nil { q = v }
		}
		alg := ""
		if ma := reAlg.FindStringSubmatch(s); len(ma) > 1 { alg = strings.TrimSpace(ma[1]) }
		ealg := ""
		if me := reEalg.FindStringSubmatch(s); len(me) > 1 { ealg = strings.ToLower(strings.TrimSpace(me[1])) }
		spiC, spiS, portC, portS := 0, 0, 0, 0
		if sc := reSpiC.FindStringSubmatch(s); len(sc) > 1 { spiC, _ = strconv.Atoi(sc[1]) }
		if ss := reSpiS.FindStringSubmatch(s); len(ss) > 1 { spiS, _ = strconv.Atoi(ss[1]) }
		if pc := rePortC.FindStringSubmatch(s); len(pc) > 1 { portC, _ = strconv.Atoi(pc[1]) }
		if ps := rePortS.FindStringSubmatch(s); len(ps) > 1 { portS, _ = strconv.Atoi(ps[1]) }

        if spiC > 0 && spiS > 0 && portC > 0 && portS > 0 {
            // Предпочтём ealg!=null, но примем и null
            preferScore := q
            if ealg != "null" && ealg != "cipher_null" && ealg != "" { preferScore += 0.1 }
			if q > bestQ {
                bestQ = preferScore
				bestAlg = alg
                bestEalg = ealg
				bestSpiC, bestSpiS, bestPortC, bestPortS = spiC, spiS, portC, portS
			}
		}
	}

	if bestQ < 0 {
        return nil, fmt.Errorf("no ipsec-3gpp candidate with full SPI/ports")
	}

	out := &SecurityParams{}
	switch bestAlg {
	case "hmac-sha-1-96", "hmac-md5-96":
		out.Algorithm = bestAlg
	default:
		out.Algorithm = "hmac-sha-1-96"
	}
	out.SpiC = bestSpiC
	out.SpiS = bestSpiS
	out.PortC = bestPortC
	out.PortS = bestPortS
    if bestEalg == "" { bestEalg = "null" }
    out.EncAlgorithm = bestEalg
	return out, nil
}
