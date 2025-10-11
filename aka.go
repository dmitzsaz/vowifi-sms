package main

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
)

// GenerateAKAResponse генерирует AKA ответ для digest аутентификации
func GenerateAKAResponse(username, realm, resHex, nonce, method, uri string, debug bool) string {
	// Преобразуем RES из hex в байты
	resBytes, err := hex.DecodeString(resHex)
	if err != nil {
		fmt.Printf("Error decoding RES: %v\n", err)
		return ""
	}
	
	// Вычисляем HA1 = MD5(username:realm:RES)
	ha1Input := fmt.Sprintf("%s:%s:", username, realm)
	h1 := md5.New()
	h1.Write([]byte(ha1Input))
	h1.Write(resBytes)
	ha1 := hex.EncodeToString(h1.Sum(nil))
	
	// Вычисляем HA2 = MD5(method:uri)
	ha2Input := fmt.Sprintf("%s:%s", method, uri)
	h2 := md5.New()
	h2.Write([]byte(ha2Input))
	ha2 := hex.EncodeToString(h2.Sum(nil))
	
	// Вычисляем response = MD5(HA1:nonce:HA2)
	responseInput := fmt.Sprintf("%s:%s:%s", ha1, nonce, ha2)
	h3 := md5.New()
	h3.Write([]byte(responseInput))
	response := hex.EncodeToString(h3.Sum(nil))
	
	if debug {
		fmt.Printf("AKA Auth Debug:\n")
		fmt.Printf("  RES: %s\n", resHex)
		fmt.Printf("  HA1: %s\n", ha1)
		fmt.Printf("  HA2: %s\n", ha2)
		fmt.Printf("  Response: %s\n", response)
	}
	
	return response
}
