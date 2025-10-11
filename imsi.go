package main

import (
	"log"

	"github.com/ebfe/scard"
)

func transmit(card *scard.Card, apdu []byte) (data []byte, sw1, sw2 byte) {
	resp, err := card.Transmit(apdu)
	if err != nil {
		log.Fatalf("APDU % X → %v", apdu, err)
	}
	if len(resp) < 2 {
		log.Fatalf("short response on % X", apdu)
	}
	sw1, sw2 = resp[len(resp)-2], resp[len(resp)-1]
	data = resp[:len(resp)-2]

	if sw1 == 0x6C {
		// Неправильная длина: повторяем с правильным Le
		apdu[len(apdu)-1] = sw2
		return transmit(card, apdu)
	}

	if sw1 == 0x61 {
		// Есть ещё данные: посылаем GET RESPONSE
		getResp := []byte{0x00, 0xC0, 0x00, 0x00, sw2}
		resp, err = card.Transmit(getResp)
		if err != nil {
			log.Fatalf("GET RESPONSE % X → %v", getResp, err)
		}
		if len(resp) < 2 {
			log.Fatalf("short response on GET RESPONSE % X", getResp)
		}
		sw1, sw2 = resp[len(resp)-2], resp[len(resp)-1]
		data = resp[:len(resp)-2]
	}

	if sw1 != 0x90 || sw2 != 0x00 {
		log.Fatalf("SW=%02X%02X on % X", sw1, sw2, apdu)
	}

	return
}

func selectAID(card *scard.Card, aid []byte) {
	transmit(card, append([]byte{0x00, 0xA4, 0x04, 0x00, byte(len(aid))}, aid...))
}

func selectFID(card *scard.Card, fid []byte) {
	transmit(card, []byte{0x00, 0xA4, 0x00, 0x00, 0x02, fid[0], fid[1]})
}

func readBinary(card *scard.Card, le byte) []byte {
	data, _, _ := transmit(card, []byte{0x00, 0xB0, 0x00, 0x00, le})
	return data
}

func decodeIMSI(raw []byte, mncLen int) (string, string, string, string) {
	nibs := make([]byte, 0, 15)
	for _, b := range raw[1:] {
		nibs = append(nibs, b&0x0F, (b>>4)&0x0F)
	}
	nibs = nibs[1:]
	digits := []byte{}
	for _, n := range nibs {
		if n == 0xF {
			break
		}
		digits = append(digits, '0'+n)
	}
	imsi := string(digits)
	mcc := imsi[:3]
	mnc := imsi[3 : 3+mncLen]
	msin := imsi[3+mncLen:]
	return imsi, mcc, mnc, msin
}

func getIMSI() (string, string, string, string) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		log.Fatal(err)
	}
	defer ctx.Release()

	readers, err := ctx.ListReaders()
	if err != nil || len(readers) == 0 {
		log.Fatal("no PC/SC readers")
	}

	card, err := ctx.Connect(readers[0], scard.ShareShared, scard.ProtocolAny)
	if err != nil {
		log.Fatal(err)
	}
	defer card.Disconnect(scard.LeaveCard)

	selectAID(card, []byte{0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02})
	selectFID(card, []byte{0x6F, 0x07})
	imsiRaw := readBinary(card, 0x10)

	// EF AD
	selectFID(card, []byte{0x6F, 0xAD})
	adRaw := readBinary(card, 4)
	mncLen := int(adRaw[3] & 0x0F)
	if mncLen != 3 {
		mncLen = 2
	}

	imsi, mcc, mnc, msin := decodeIMSI(imsiRaw, mncLen)

	return imsi, mcc, mnc, msin
}
