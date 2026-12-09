package main

import (
	"crypto/rand"
	mrand "math/rand/v2"
)

const (
	lwoV2MarkerMask = 0b1100_0000
	lwoV2Marker     = 0b0100_0000
	lwoV2MaxPadding = 256
)

type lwoV2Verdict int

const (
	lwoV2Plain lwoV2Verdict = iota
	lwoV2Valid
	lwoV2Invalid
)

func lwoV2Pad(packet []byte) ([]byte, error) {
	if len(packet) == 0 || (packet[0] != lwoInitiation && packet[0] != lwoResponse) {
		return nil, nil
	}
	padding := make([]byte, 1+mrand.IntN(lwoV2MaxPadding))
	if _, err := rand.Read(padding); err != nil {
		return nil, err
	}
	padded := make([]byte, 0, len(packet)+len(padding))
	padded = append(padded, packet...)
	padded = append(padded, padding...)
	return padded, nil
}

func lwoV2ObfuscationByte(key []byte, lenMix byte, index int) byte {
	return key[index%len(key)] + lenMix + byte(index)
}

func lwoV2MarkerByte(key []byte, lenMix byte) byte {
	return (key[0]+lenMix)&^lwoV2MarkerMask | lwoV2Marker
}

func lwoV2Claims(packet []byte) bool {
	return len(packet) > 1 && packet[1]&lwoV2MarkerMask == lwoV2Marker
}

func lwoV2Xor(packet, key []byte, lenMix byte) {
	for i := range packet {
		packet[i] ^= lwoV2ObfuscationByte(key, lenMix, i)
	}
}

func lwoV2Obfuscate(packet, key []byte) {
	if len(packet) == 0 || len(key) != 32 {
		return
	}
	lenMix := byte(len(packet))
	protected := 0
	switch packet[0] {
	case lwoData:
		protected = 16
	case lwoInitiation:
		protected = 148
	case lwoResponse:
		protected = 92
	default:
		return
	}
	if len(packet) < protected {
		return
	}
	lwoV2Xor(packet[:protected], key, lenMix)
	packet[1] = lwoV2MarkerByte(key, lenMix)
}

func lwoV2Deobfuscate(packet, key []byte) (lwoV2Verdict, int) {
	if len(key) != 32 {
		return lwoV2Invalid, 0
	}
	if len(packet) < 32 {
		if lwoV2Claims(packet) {
			return lwoV2Invalid, 0
		}
		return lwoV2Plain, len(packet)
	}
	if !lwoV2Claims(packet) {
		return lwoV2Plain, len(packet)
	}
	lenMix := byte(len(packet))
	valid := packet[1] == lwoV2MarkerByte(key, lenMix) &&
		packet[2] == lwoV2ObfuscationByte(key, lenMix, 2) &&
		packet[3] == lwoV2ObfuscationByte(key, lenMix, 3)
	if !valid {
		return lwoV2Invalid, 0
	}
	messageType := packet[0] ^ (key[0] + lenMix)
	trimTo := 0
	switch messageType {
	case lwoData:
		lwoV2Xor(packet[:16], key, lenMix)
	case lwoInitiation:
		if len(packet) < 148 || len(packet) > 148+lwoV2MaxPadding {
			return lwoV2Invalid, 0
		}
		lwoV2Xor(packet[:148], key, lenMix)
		trimTo = 148
	case lwoResponse:
		if len(packet) < 92 || len(packet) > 92+lwoV2MaxPadding {
			return lwoV2Invalid, 0
		}
		lwoV2Xor(packet[:92], key, lenMix)
		trimTo = 92
	default:
		return lwoV2Invalid, 0
	}
	packet[1] = 0
	if trimTo == 0 {
		trimTo = len(packet)
	}
	return lwoV2Valid, trimTo
}
