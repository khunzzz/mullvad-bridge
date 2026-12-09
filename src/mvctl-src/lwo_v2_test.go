package main

import (
	"bytes"
	"testing"
)

func fakeLwoV2Packet(messageType byte, length int) []byte {
	packet := make([]byte, length)
	packet[0] = messageType
	for i := 4; i < len(packet); i++ {
		packet[i] = byte(i)
	}
	return packet
}

func TestLwoV2RoundTrips(t *testing.T) {
	key := bytes.Repeat([]byte{0xef}, 32)
	for _, test := range []struct {
		messageType byte
		length      int
		trimTo      int
	}{
		{lwoInitiation, 148, 148},
		{lwoResponse, 92, 92},
		{lwoData, 132, 132},
	} {
		original := fakeLwoV2Packet(test.messageType, test.length)
		packet := append([]byte(nil), original...)
		padded, err := lwoV2Pad(packet)
		if err != nil {
			t.Fatal(err)
		}
		if padded != nil {
			packet = padded
		}
		if test.messageType != lwoData && (len(packet) <= len(original) || len(packet) > len(original)+lwoV2MaxPadding) {
			t.Fatalf("invalid padded length %d", len(packet))
		}
		lwoV2Obfuscate(packet, key)
		if !lwoV2Claims(packet) || bytes.Equal(packet[:16], original[:16]) {
			t.Fatalf("type %d was not obfuscated", test.messageType)
		}
		if test.messageType == lwoData && !bytes.Equal(packet[16:], original[16:]) {
			t.Fatal("data payload beyond the protected area changed")
		}
		verdict, trimTo := lwoV2Deobfuscate(packet, key)
		if verdict != lwoV2Valid || trimTo != test.trimTo {
			t.Fatalf("type %d: verdict %d, trim %d", test.messageType, verdict, trimTo)
		}
		if !bytes.Equal(packet[:test.trimTo], original) {
			t.Fatalf("type %d round trip differs", test.messageType)
		}
	}
}

func TestLwoV2PlainAndCookiePackets(t *testing.T) {
	key := bytes.Repeat([]byte{0xef}, 32)
	plain := fakeLwoV2Packet(lwoData, 132)
	if verdict, _ := lwoV2Deobfuscate(plain, key); verdict != lwoV2Plain {
		t.Fatal("plain WireGuard packet was not passed through")
	}
	cookie := fakeLwoV2Packet(lwoCookie, 64)
	lwoV2Obfuscate(cookie, key)
	if verdict, _ := lwoV2Deobfuscate(cookie, key); verdict != lwoV2Plain {
		t.Fatal("cookie reply was not passed through")
	}
}

func TestLwoV2RejectsInvalidPackets(t *testing.T) {
	key := bytes.Repeat([]byte{0xef}, 32)
	for _, index := range []int{1, 2, 3} {
		packet := fakeLwoV2Packet(lwoData, 132)
		lwoV2Obfuscate(packet, key)
		packet[index] ^= 1
		if verdict, _ := lwoV2Deobfuscate(packet, key); verdict == lwoV2Valid {
			t.Fatalf("tampered byte %d validated", index)
		}
	}
	short := fakeLwoV2Packet(lwoData, 31)
	lwoV2Obfuscate(short, key)
	short[1] = lwoV2Marker
	if verdict, _ := lwoV2Deobfuscate(short, key); verdict != lwoV2Invalid {
		t.Fatal("short data packet validated")
	}
	oversized := fakeLwoV2Packet(lwoInitiation, 148+lwoV2MaxPadding+1)
	lwoV2Obfuscate(oversized, key)
	if verdict, _ := lwoV2Deobfuscate(oversized, key); verdict != lwoV2Invalid {
		t.Fatal("over-padded handshake validated")
	}
}

func TestLwoV2LengthMixing(t *testing.T) {
	key := bytes.Repeat([]byte{0xef}, 32)
	original := fakeLwoV2Packet(lwoData, 132)
	a := append([]byte(nil), original...)
	b := append(append([]byte(nil), original...), 0)
	lwoV2Obfuscate(a, key)
	lwoV2Obfuscate(b, key)
	if bytes.Equal(a[:16], b[:16]) {
		t.Fatal("packet length did not affect obfuscation")
	}
	a = a[:len(a)-1]
	if verdict, _ := lwoV2Deobfuscate(a, key); verdict == lwoV2Valid {
		t.Fatal("truncated packet validated")
	}
}
