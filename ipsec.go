package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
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
	ProposedLocalSpiC int
	ProposedLocalSpiS int
	// pcap
	CaptureCmd    *exec.Cmd
	CaptureFile   string
	debug         bool
}

type SecurityParams struct {
	Algorithm string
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

func (i *IPSecManager) SetupIPSec(ikHex string, securityServer string) (*SecurityParams, error) {
	// Сохраняем IK ключ для дальнейшего использования
	i.IKHex = ikHex
	
	// Парсим параметры Security-Server
	params, err := ParseSecurityServer(securityServer)
	if err != nil {
		return nil, fmt.Errorf("error parsing Security-Server: %v", err)
	}
	
	// Очищаем существующие политики и состояния (чистая база)
	if i.debug {
		fmt.Println("[+] Clearing existing IPSec policies...")
	}

	exec.Command("ip", "-6", "xfrm", "policy", "deleteall").Run()
	exec.Command("ip", "-6", "xfrm", "state", "deleteall").Run()

	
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
		fmt.Printf("[+] Parameters IPSec: remote spi-c=%d spi-s=%d port-c=%d port-s=%d alg=%s\n", params.SpiC, params.SpiS, params.PortC, params.PortS, params.Algorithm)
		fmt.Printf("[+] Local SPI: c=%d s=%d\n", params.LocalSpiC, params.LocalSpiS)
	}
	
	return params, nil
}

// AddConnectionSA добавляет SA и политику для конкретного соединения (как в Asterisk)
func (i *IPSecManager) AddConnectionSA(localPort, remotePort int, localSpiC, localSpiS, remoteSpiC, remoteSpiS uint32, authAlg string) error {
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
	exec.Command("ip", "-6", "xfrm", "policy", "deleteall").Run()
	exec.Command("ip", "-6", "xfrm", "state", "deleteall").Run()
	
	// SA #1 (OUT): local -> remote (secure port), используем ЛОКАЛЬНЫЙ SPI-C
	cmd := exec.Command("ip", "-6", "xfrm", "state", "add",
		"src", i.LocalIP,
		"dst", i.RemoteIP,
		"proto", "esp",
		"spi", fmt.Sprintf("0x%x", localSpiC),
		"reqid", strconv.Itoa(int(localSpiC)),
		"mode", "transport",
		"sel", "src", i.LocalIP, "dst", i.RemoteIP,
		"sport", strconv.Itoa(localPort), "dport", strconv.Itoa(remotePort),
		"auth", authAlg, keyHexWithPrefix,
		"enc", "cipher_null", "")
	
	fmt.Printf("[*] SA #1 OUT (local:%d -> remote:%d spi=0x%x): %s\n", localPort, remotePort, localSpiC, strings.Join(cmd.Args, " "))
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating SA #1: %v, output: %s", err, output)
	}
	
	// SA #2 (IN): remote -> local (secure port), используем УДАЛЁННЫЙ SPI-S
	cmd = exec.Command("ip", "-6", "xfrm", "state", "add",
		"src", i.RemoteIP,
		"dst", i.LocalIP,
		"proto", "esp",
		"spi", fmt.Sprintf("0x%x", remoteSpiS),
		"reqid", strconv.Itoa(int(remoteSpiS)),
		"mode", "transport",
		"sel", "src", i.RemoteIP, "dst", i.LocalIP,
		"sport", strconv.Itoa(remotePort), "dport", strconv.Itoa(localPort),
		"auth", authAlg, keyHexWithPrefix,
		"enc", "cipher_null", "")
	
	fmt.Printf("[*] SA #2 IN (remote:%d -> local:%d spi=0x%x): %s\n", remotePort, localPort, remoteSpiS, strings.Join(cmd.Args, " "))
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating SA #2: %v, output: %s", err, output)
	}
	
	// Policy #1: OUT (local -> remote:secure)
	cmd = exec.Command("ip", "-6", "xfrm", "policy", "add",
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
	cmd = exec.Command("ip", "-6", "xfrm", "policy", "add",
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
func (i *IPSecManager) AddDualConnectionSA(localPortC, localPortS, remotePortC, remotePortS int, localSpiC, localSpiS, remoteSpiC, remoteSpiS uint32, authAlg string) error {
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

	if i.debug {
		fmt.Printf("[*] Adding 4 SA/4 policy: C:%d/S:%d -> c:%d/s:%d\n", localPortC, localPortS, remotePortC, remotePortS)
	}

	// Поток 1: localPortC -> s-port (OUT uses remoteSpiS, IN uses localSpiC)
	// OUT state
	cmd := exec.Command("ip", "-6", "xfrm", "state", "add",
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
		"enc", "cipher_null", "")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating OUT state (C->s): %v, output: %s", err, output)
	}
	// IN state
	cmd = exec.Command("ip", "-6", "xfrm", "state", "add",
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
		"enc", "cipher_null", "")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating IN state (s->C): %v, output: %s", err, output)
	}
	// OUT policy
	cmd = exec.Command("ip", "-6", "xfrm", "policy", "add",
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
	cmd = exec.Command("ip", "-6", "xfrm", "policy", "add",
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
	cmd = exec.Command("ip", "-6", "xfrm", "state", "add",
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
		"enc", "cipher_null", "")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating OUT state (S->c): %v, output: %s", err, output)
	}
	// IN state
	cmd = exec.Command("ip", "-6", "xfrm", "state", "add",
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
		"enc", "cipher_null", "")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error creating IN state (c->S): %v, output: %s", err, output)
	}
	// OUT policy
	cmd = exec.Command("ip", "-6", "xfrm", "policy", "add",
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
	cmd = exec.Command("ip", "-6", "xfrm", "policy", "add",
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
		fmt.Printf("[*] ESP capture already active: %s\n", i.CaptureFile)
	}

	return nil
}

func ParseSecurityServer(header string) (*SecurityParams, error) {
	// Ищем параметры ipsec-3gpp
	re := regexp.MustCompile(`ipsec-3gpp\s*;\s*([^,]+)`)
	matches := re.FindAllStringSubmatch(header, -1)
	
	if len(matches) == 0 {
		return nil, fmt.Errorf("ipsec-3gpp parameters not found")
	}
	
	params := &SecurityParams{}
	
	// Парсим первый набор параметров
	paramStr := matches[0][1]
	
	// Алгоритм
	if m := regexp.MustCompile(`alg=([^;]+)`).FindStringSubmatch(paramStr); len(m) > 1 {
		params.Algorithm = m[1]
	}
	
	// SPI-C
	if m := regexp.MustCompile(`spi-c=(\d+)`).FindStringSubmatch(paramStr); len(m) > 1 {
		params.SpiC, _ = strconv.Atoi(m[1])
	}
	
	// SPI-S
	if m := regexp.MustCompile(`spi-s=(\d+)`).FindStringSubmatch(paramStr); len(m) > 1 {
		params.SpiS, _ = strconv.Atoi(m[1])
	}
	
	// Port-C
	if m := regexp.MustCompile(`port-c=(\d+)`).FindStringSubmatch(paramStr); len(m) > 1 {
		params.PortC, _ = strconv.Atoi(m[1])
	}
	
	// Port-S
	if m := regexp.MustCompile(`port-s=(\d+)`).FindStringSubmatch(paramStr); len(m) > 1 {
		params.PortS, _ = strconv.Atoi(m[1])
	}
	
	return params, nil
}
