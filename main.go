package main

import (
	"encoding/hex"
	"fmt"
	"log"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"flag"
	"regexp"
)

const (
	imei = ""
)

var (
	pcscfAddr string
	username string
	realm    string
	uri      string
	debug    bool = false
)

func main() {
	if imei == "" {
		log.Fatalf("IMEI is required. Open main.go and set imei variable.")
	}

	// Получаем аргумент из командной строки
	pcscfAddrPtr := flag.String("p", "", "P-CSCF")
	debugPtr := flag.Bool("d", false, "Debug")
	printImsi := flag.Bool("i", false, "Get IMSI")
	flag.Parse()

	if *printImsi {
		imsi, mcc, mnc, _ := getIMSI()
		fmt.Println("IMSI:", imsi)
		fmt.Println("MCC:", mcc)
		fmt.Println("MNC:", mnc)
		return
	}

	if *pcscfAddrPtr == "" {
		log.Fatalf("P-CSCF is required")
	}
    pcscfAddr = *pcscfAddrPtr
	debug = *debugPtr

    // Соберём адрес P-CSCF с портом: IPv6 в [..], IPv4 без скобок
    host := pcscfAddr
    if strings.Contains(host, ":") && !strings.Contains(host, "]") {
        pcscfAddr = "[" + host + "]:5060"
    } else if !strings.Contains(host, "]") {
        pcscfAddr = host + ":5060"
    }

	imsi, mcc, mnc, _ := getIMSI()

	if l := len(mnc); l < 3 {
		mnc = strings.Repeat("0", 3-l) + mnc
	}

	realm    = "ims.mnc" + mnc + ".mcc" + mcc + ".3gppnetwork.org"
	username = imsi + "@" + realm
	uri      = "sip:" + realm

	rand.Seed(time.Now().UnixNano())

	if debug {
		if _, err := exec.LookPath("tcpdump"); err != nil {
			log.Fatalf("tcpdump is required: %v", err)
		}
	}
	
    // Определяем семейство удалённого адреса и выбираем локальный IP того же семейства
	var err error
    rawHost := *pcscfAddrPtr
    remoteIP := net.ParseIP(rawHost)
    var localIP string
    if remoteIP != nil && remoteIP.To4() == nil {
        // IPv6
        localIP, err = getLocalIPFromInterface("tun23")
    } else {
        // IPv4 (или неизвестно) — пробуем IPv4
        localIP, err = getLocalIPv4FromInterface("tun23")
        if err != nil {
            // fallback: попробуем IPv6
            localIP, err = getLocalIPFromInterface("tun23")
        }
    }
	
	if err != nil {
		log.Fatalf("Error getting IP from tun23: %v", err)
	}
	fmt.Printf("[+] Local IP (tun23): %s\n", localIP)
	fmt.Printf("[+] Remote IP (pcscf): %s\n", pcscfAddr)

	// Предлагаемые локальные SPI для первого REGISTER
	localSpiC := 0x80000000 + rand.Intn(0x7fffffff)
	localSpiS := 0x40000000 + rand.Intn(0x3fffffff)

	// Предлагаемые локальные порты для последующего защищённого канала (c/s)
	portBase := 40000 + rand.Intn(1000)
	setInitialLocalPorts(portBase, portBase+1)

	// Создаём SIP клиент
	client := NewSIPClient(localIP, pcscfAddr, debug)
	
	// Отправляем первый REGISTER
	fmt.Println("\n[*] Step 1: Sending initial REGISTER without authentication...")
	// Вставляем локальные SPI в глобальные переменные для первого REGISTER
	setInitialLocalSpis(uint32(localSpiC), uint32(localSpiS))
	err = client.SendInitialRegister()
	if err != nil {
		log.Fatalf("Error sending REGISTER: %v", err)
	}
	
	// Ждём 401 ответ
	response, err := client.ReadResponse()
	if err != nil {
		log.Fatalf("Error reading response: %v", err)
	}
	
	fmt.Printf("\n[*] Received response: %d %s\n", response.StatusCode, response.StatusReason)
	
	if response.StatusCode == 401 {
		
		// Парсим параметры из 401
		authParams, err := Parse401Response(response, debug)
		if err != nil {
			log.Fatalf("Error parsing 401: %v", err)
		}
		if debug {
			fmt.Printf("[+] Nonce: %s\n", authParams.Nonce)
			fmt.Printf("[+] RAND: %s\n", authParams.Rand)
			fmt.Printf("[+] AUTN: %s\n", authParams.Autn)
		}
		// Сохраняем Security-Verify для всех последующих исходящих сообщений
		client.SecurityVerify = authParams.SecurityServer
		
		// Выполняем SIM аутентификацию
		fmt.Println("\n[*] Step 3: Performing SIM authentication...")
		simAuth := NewSIMAuth(0, debug)
		authResult, err := simAuth.Authenticate(authParams.Rand, authParams.Autn)
		if err != nil {
			log.Fatalf("Error SIM authentication: %v", err)
		}
		
		akaResponse := GenerateAKAResponse(username, realm, authResult.RES, 
			authParams.Nonce, "REGISTER", uri, debug)
		if debug {
			fmt.Printf("[+] AKA Response: %s\n", akaResponse)
		}
		
		// Настраиваем IPSec
		fmt.Println("\n[*] Step 5: Setting up XFRM...")
		// Извлекаем IP адрес из pcscfAddr формата "[ipv6]:port"
		pcscfIP := pcscfAddr
		if strings.HasPrefix(pcscfIP, "[") {
			endIdx := strings.Index(pcscfIP, "]")
			if endIdx > 0 {
				pcscfIP = pcscfIP[1:endIdx]
			}
		}
		
		// Если не получили Remote IP из Path, используем P-CSCF адрес
		remoteIP := authParams.RemoteIP
		if remoteIP == "" || len(remoteIP) < 10 {
			remoteIP = pcscfIP
			//fmt.Printf("[!] Using P-CSCF IP as remote IP: %s\n", remoteIP)
		}
		
		// Этап 6: Отправка аутентифицированного REGISTER
		fmt.Println("\n[*] Step 6: Sending authenticated REGISTER...")
		
		ipsec := NewIPSecManager(localIP, remoteIP, debug)
		// Передаем предложенные локальные SPI в менеджер
		ipsec.ProposedLocalSpiC = localSpiC
		ipsec.ProposedLocalSpiS = localSpiS
        secParams, err := ipsec.SetupIPSec(authResult.IK, authResult.CK, authParams.SecurityServer)
		if err != nil {
			log.Fatalf("Error setting up IPSec: %v", err)
		}
		
		err = client.SendAuthenticatedRegister(authParams, akaResponse, secParams, ipsec)
		if err != nil {
			log.Fatalf("Error sending authenticated REGISTER: %v", err)
		}
		
		// Читаем финальный ответ
		finalResponse, err := client.ReadResponse()
		if err != nil {
			log.Fatalf("Error reading final response: %v", err)
		}
		
		fmt.Printf("\n[*] Final response: %d %s\n", finalResponse.StatusCode, finalResponse.StatusReason)
		if finalResponse.StatusCode == 200 {
			// Сохраним Service-Route из ответа 200
			if sr, ok := finalResponse.Headers["Service-Route"]; ok {
				client.ServiceRoute = sr
			}
            // Сохраним Path из ответа 200 (приоритетнее для маршрутизации)
			if path, ok := finalResponse.Headers["Path"]; ok {
				client.Path = path
				if debug { fmt.Printf("[+] Path: %s\n", client.Path) }
			}
			// Сохраним Security-Verify, если вдруг пришёл в 200 OK
			if sv, ok := finalResponse.Headers["Security-Server"]; ok && client.SecurityVerify == "" {
				client.SecurityVerify = sv
			}
            // Извлечём все P-Associated-URI и выберем по приоритетам:
            // 1) <sip:+E164@ims.mncXXX.mccYYY.3gppnetwork.org>
            // 2) <tel:+E164>
            // 3) <sip:+E164@*>
            // (fallback) <sip:digits@ims.mncXXX.mccYYY.3gppnetwork.org>
            {
                var allPAU []string
                if getAll := finalResponse.GetAll; getAll != nil {
                    allPAU = finalResponse.GetAll("P-Associated-URI")
                }
                if pauOne, ok := finalResponse.Headers["P-Associated-URI"]; ok {
                    allPAU = append(allPAU, pauOne)
                }
                if len(allPAU) > 0 {
                    reTel := regexp.MustCompile(`<tel:([^>]+)>`)
                    reSip := regexp.MustCompile(`<sip:([^@>]+)@([^>]+)>`)

                    var candSipImsPlus, candTelPlus, candSipPlus, candSipImsDigits string

                    for _, v := range allPAU {
                        // tel:
                        if m := reTel.FindStringSubmatch(v); len(m) > 1 {
                            num := strings.TrimSpace(m[1])
                            if strings.HasPrefix(num, "+") {
                                if candTelPlus == "" { candTelPlus = num }
                            } else if candTelPlus == "" && num != "" {
                                // сохраним как менее приоритетный вариант
                                if candSipImsDigits == "" { candSipImsDigits = num }
                            }
                            continue
                        }
                        // sip:
                        if m := reSip.FindStringSubmatch(v); len(m) > 2 {
                            user := strings.TrimSpace(m[1])
                            host := strings.TrimSpace(m[2])
                            if idx := strings.Index(host, ";"); idx > 0 { host = host[:idx] }
                            if strings.HasPrefix(user, "+") {
                                if candSipImsPlus == "" { candSipImsPlus = user }
                                continue
                            }
                            if strings.HasPrefix(user, "+") && candSipPlus == "" {
                                candSipPlus = user
                                continue
                            }
                            if  candSipImsDigits == "" {
                                // число без '+', сохраним как наименьший приоритет
                                candSipImsDigits = user
                            }
                        }
                    }

                    var chosen string
                    switch {
                    case candSipImsPlus != "":
                        chosen = candSipImsPlus
                    case candTelPlus != "":
                        chosen = candTelPlus
                    case candSipPlus != "":
                        chosen = candSipPlus
                    case candSipImsDigits != "":
                        // добавим '+' как эвристику, если выглядит как номер
                        if strings.HasPrefix(candSipImsDigits, "+") { chosen = candSipImsDigits } else { chosen = "+" + candSipImsDigits }
                    }

                    if chosen != "" {
                        client.AssociatedMSISDN = chosen
                        if debug { fmt.Printf("[+] Associated MSISDN selected: %s\n", client.AssociatedMSISDN) }
                    } else if debug {
                        fmt.Println("[!] P-Associated-URI present but no usable MSISDN found")
                    }
                }
            }
		fmt.Println("[+] IMS client successfully registered in the network")
		if err := client.SendSubscribeReg(600000); err != nil {
			fmt.Printf("[!] Error sending SUBSCRIBE: %v\n", err)
		} else if debug {
			fmt.Println("[+] SUBSCRIBE (reg) sent")
		}
			fmt.Println("\n[*] Listening for incoming SIP messages... (Ctrl+C to exit)")
			for {
				// Конкурентное чтение: UDP(c), UDP(s), TCP
				msgCh := make(chan struct{
					start string
					headers map[string]string
					body []byte
					err error
					src string
				}, 2)
				// UDP(s)
				go func(){
					start, headers, body, err := client.ReadSIPMessageBytesUDP(2 * time.Second)
					msgCh <- struct{start string; headers map[string]string; body []byte; err error; src string}{start, headers, body, err, "udp-s"}
				}()
				// TCP
				go func(){
					start, headers, body, err := client.ReadSIPMessageBytes(2 * time.Second)
					msgCh <- struct{start string; headers map[string]string; body []byte; err error; src string}{start, headers, body, err, "tcp"}
				}()

				var (
					start string
					headers map[string]string
					body []byte
					err error
					src string
				)
				// ждём первое успешное
				for i:=0; i<2; i++ {
					m := <-msgCh
					if m.err == nil {
						start, headers, body, err, src = m.start, m.headers, m.body, m.err, m.src
						break
					}
					if i == 1 { // все два с ошибкой
						err = m.err
					}
				}
				if err != nil {
					// Не выходим по таймаутам — продолжаем слушать
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						//if debug { fmt.Println("[*] read timeout, continue listening...") }
						continue
					}
					if strings.Contains(strings.ToLower(err.Error()), "timeout") {
						//if debug { fmt.Println("[*] read timeout, continue listening...") }
						continue
					}
					fmt.Printf("[!] Error reading SIP: %v\n", err)
					break
				}
				if debug {
					fmt.Printf("[*] Received on %s\n", src)
				}
				method := strings.Fields(start)
				if len(method) > 0 && strings.ToUpper(method[0]) == "MESSAGE" {
					//toURI := strings.Split(strings.Split(start, "\n")[0], " ")[1]
					//fmt.Println(toURI)

					ct := strings.ToLower(headers["content-type"])
					//cte := strings.ToLower(headers["content-transfer-encoding"])
					// Сохраняем Service-Route (если пришёл ранее) для последующих запросов
					if sr, ok := headers["service-route"]; ok && client.ServiceRoute == "" {
						client.ServiceRoute = sr
					}
					if sv, ok := headers["security-server"]; ok && client.SecurityVerify == "" {
						client.SecurityVerify = sv
					}
					// Печатаем сырой SIP-пакет MESSAGE
					if debug {
						fmt.Println("\n=== Incoming SIP MESSAGE (raw) ===")
						fmt.Print(start)
						fmt.Println("=== END raw ===\n")
					}

					if err := client.Send200OKForMessage(headers); err != nil {
						fmt.Printf("[!] Error sending 200 OK on MESSAGE: %v\n", err)
					}

					// Сразу шлём 200 OK на MESSAGE
					if strings.Contains(ct, "application/vnd.3gpp.sms") {
						// Разбираем RP-DATA и строим RP-ACK с DELIVER-REPORT (успех)
						if rpMr, tpdu, err := parseRpData(body); err == nil {
							_ = tpdu // сейчас не используем поля, только факт DELIVER
							//dr := buildDeliverReportTpduSuccess()
							rpAck := buildRpAck(rpMr)

							if debug {
								fmt.Println("rpAck hex", hex.EncodeToString(rpAck))
							}

							// Отправляем обратно SIP MESSAGE (RP-ACK) на URI из REGISTER
							reqURI := uri
							originalCallID := headers["call-id"]
							callID := generateUUID()
							cseqStr := headers["cseq"]
							cseqParts := strings.Split(cseqStr, " ")
							cseqNum := 1
							if len(cseqParts) > 0 {
								if n, err := strconv.Atoi(cseqParts[0]); err == nil {
									cseqNum = n
								}
							}
							client.CSeq = cseqNum - 1
							if err := client.SendSmsRpAck(reqURI, headers, originalCallID, callID, rpAck); err != nil {
								fmt.Printf("[!] Error sending RP-ACK: %v\n", err)
							}
						} else {
							fmt.Printf("[!] Error parsing RP-DATA: %v\n", err)
						}
						// Сохраняем сырые байты в sms.bin
						if err := os.WriteFile("sms.bin", body, 0644); err != nil {
							fmt.Printf("[!] Error writing sms.bin: %v\n", err)
						} else {
							if debug {
								fmt.Printf("[+] SMS binary data saved to sms.bin (%d bytes)\n", len(body))
							}
						}
						// Печать hex-репрезентации
						hexStr := strings.ToUpper(hex.EncodeToString(body))

						if debug {
							fmt.Println("=== SMS HEX ===")
							fmt.Println(hexStr)
							fmt.Println("=== END SMS HEX ===")
						}

						if sms, err := decodeSms3gpp(body); err == nil {
							fmt.Println("\n=== Received SMS (decoded) ===")
							fmt.Println("Phone number:", sms.Sender)
							fmt.Println("Message:", sms.Text)
							fmt.Println("=== END SMS ===\n")
						} else {
							fmt.Printf("[!] Error decoding SMS: %v\n", err)
						}
						continue
					}
				}

				if len(method) > 0 {
					m := strings.ToUpper(method[0])
					if m == "SIP/2.0" {
						if debug {
							fmt.Println("[*] Received SIP response")
						}
					} else if m == "NOTIFY" {
						if debug {
							fmt.Println("[*] Incoming NOTIFY (Event: reg) — sending 200 OK")
						}
						if err := client.Send200OKForMessageUDP(headers); err != nil {
							fmt.Printf("[!] Error sending 200 OK on NOTIFY: %v\n", err)
						}
					}
				}
				if debug {
					fmt.Println("\n=== Incoming SIP message ===")
					fmt.Println(start)
					for k, v := range headers { fmt.Printf("%s: %s\n", k, v) }
					if len(body) > 0 { fmt.Printf("\n%s\n", string(body)) }
					fmt.Println("=== END MESSAGE ===\n")
				}
			}
		} else {
			fmt.Println("\n❌ Registration failed")
		}
	} else {
		fmt.Printf("\n[!] Unexpected response: %d %s\n", response.StatusCode, response.StatusReason)
	}
}

func getLocalIPFromInterface(ifaceName string) (string, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return "", err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return "", err
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ipnet.IP.To16() != nil && ipnet.IP.To4() == nil {
				return ipnet.IP.String(), nil
			}
		}
	}
	return "", fmt.Errorf("IPv6 address not found on interface %s", ifaceName)
}

func getLocalIPv4FromInterface(ifaceName string) (string, error) {
    iface, err := net.InterfaceByName(ifaceName)
    if err != nil {
        return "", err
    }
    addrs, err := iface.Addrs()
    if err != nil {
        return "", err
    }
    for _, addr := range addrs {
        if ipnet, ok := addr.(*net.IPNet); ok {
            if ip := ipnet.IP.To4(); ip != nil {
                return ip.String(), nil
            }
        }
    }
    return "", fmt.Errorf("IPv4 address not found on interface %s", ifaceName)
}
