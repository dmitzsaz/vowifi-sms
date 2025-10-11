package main

import (
	"encoding/hex"
	"fmt"
	"github.com/ebfe/scard"
)

type SIMAuth struct {
	readerIndex int
	ctx         *scard.Context
	debug       bool
}

type AuthResult struct {
	RES  string
	CK   string
	IK   string
	AUTS string
}

func NewSIMAuth(readerIndex int, debug bool) *SIMAuth {
	return &SIMAuth{readerIndex: readerIndex, debug: debug}
}

func (s *SIMAuth) Authenticate(rand, autn string) (*AuthResult, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, fmt.Errorf("error establishing context: %v", err)
	}
	defer ctx.Release()
	s.ctx = ctx

	readers, err := ctx.ListReaders()
	if err != nil {
		return nil, fmt.Errorf("error getting readers: %v", err)
	}
	if len(readers) <= s.readerIndex {
		return nil, fmt.Errorf("reader %d not found", s.readerIndex)
	}

	card, err := ctx.Connect(readers[s.readerIndex], scard.ShareShared, scard.ProtocolAny)
	if err != nil {
		return nil, fmt.Errorf("error connecting to card: %v", err)
	}
	defer card.Disconnect(scard.LeaveCard)

	if s.debug {
		fmt.Println("[*] Step 1: Reader connected →", readers[s.readerIndex])
	}

	apdu := hexToBytes("00A40004022F00")
	rsp, err := card.Transmit(apdu)
	if err != nil {
		return nil, fmt.Errorf("error selecting EF.DIR: %v", err)
	}

	sw1, sw2 := rsp[len(rsp)-2], rsp[len(rsp)-1]
	if sw1 == 0x6A && sw2 == 0x82 {
		if s.debug {
			fmt.Println("[*] EF.DIR not found, skipping...")
		}
	} else if sw1 == 0x61 {
		apdu = []byte{0x00, 0xC0, 0x00, 0x00, sw2}
		rsp, err = card.Transmit(apdu)
		if err != nil {
			return nil, fmt.Errorf("error GET RESPONSE EF.DIR: %v", err)
		}
		if s.debug {
			fmt.Printf("[*] EF.DIR response: % X\n", rsp)
		}
	} else if sw1 == 0x90 && sw2 == 0x00 {
		if s.debug {
			fmt.Println("[*] EF.DIR selected successfully (9000)")
		}
	} else {
		return nil, fmt.Errorf("unexpected status selecting EF.DIR: %02X%02X", sw1, sw2)
	}

	usimAID := []byte{0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02}
	apdu = append([]byte{0x00, 0xA4, 0x04, 0x04, byte(len(usimAID))}, usimAID...)
	rsp, err = card.Transmit(apdu)
	if err != nil {
		return nil, fmt.Errorf("error selecting ADF USIM: %v", err)
	}
	sw1, sw2 = rsp[len(rsp)-2], rsp[len(rsp)-1]
	if sw1 == 0x61 {
		apdu = []byte{0x00, 0xC0, 0x00, 0x00, sw2}
		rsp, err = card.Transmit(apdu)
		if err != nil {
			return nil, fmt.Errorf("error GET RESPONSE ADF USIM: %v", err)
		}
	}
	if s.debug {
		fmt.Println("[*] ADF USIM selected")
	}

	randBytes, err := hex.DecodeString(rand)
	if err != nil {
		return nil, fmt.Errorf("invalid RAND: %v", err)
	}
	autnBytes, err := hex.DecodeString(autn)
	if err != nil {
		return nil, fmt.Errorf("invalid AUTN: %v", err)
	}

	authData := append([]byte{0x10}, randBytes...) // RAND TLV
	authData = append(authData, 0x10)              // AUTN tag
	authData = append(authData, autnBytes...)

	apdu = append([]byte{0x00, 0x88, 0x00, 0x81, byte(len(authData))}, authData...)
	if s.debug {
		fmt.Printf("[*] Step 3: Performing SIM authentication...\nAPDU: % X\n", apdu)
	}

	rsp, err = card.Transmit(apdu)
	if err != nil {
		return nil, fmt.Errorf("error sending AUTHENTICATE: %v", err)
	}

	sw1, sw2 = rsp[len(rsp)-2], rsp[len(rsp)-1]
	if sw1 == 0x61 {
		apdu = []byte{0x00, 0xC0, 0x00, 0x00, sw2}
		rsp, err = card.Transmit(apdu)
		if err != nil {
			return nil, fmt.Errorf("error GET RESPONSE AUTH: %v", err)
		}
	}

	if s.debug {
		fmt.Printf("[*] Authentication response: % X\n", rsp)
	}

	if len(rsp) < 2 {
		return nil, fmt.Errorf("too short authentication response")
	}

	result := &AuthResult{}
	rc := rsp[0]

	switch rc {
	case 0xDB:
		pos := 1

		resLen := int(rsp[pos])
		pos++
		result.RES = hex.EncodeToString(rsp[pos : pos+resLen])
		pos += resLen

		ckLen := int(rsp[pos])
		pos++
		result.CK = hex.EncodeToString(rsp[pos : pos+ckLen])
		pos += ckLen

		ikLen := int(rsp[pos])
		pos++
		result.IK = hex.EncodeToString(rsp[pos : pos+ikLen])

		if s.debug {
			fmt.Printf("[+] Auth OK → RES=%s CK=%s IK=%s\n", result.RES, result.CK, result.IK)
		}

	case 0xDC:
		if len(rsp) >= 17 {
			result.AUTS = hex.EncodeToString(rsp[2:16])
			if s.debug {
				fmt.Printf("[!] Sync failure → AUTS=%s\n", result.AUTS)
			}
		} else {
			return nil, fmt.Errorf("invalid AUTS response")
		}

	default:
		return nil, fmt.Errorf("unknown response code: 0x%02X", rc)
	}

	return result, nil
}

func hexToBytes(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}
