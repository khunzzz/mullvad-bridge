package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

// Mirrors test_obfuscation and test_obfuscation_reserved_byte_uses_full_random_byte from
// tunnel-obfuscation/src/lwo/mod.rs.
func fakePacket() []byte {
	pkt := make([]byte, 32+100)
	pkt[0] = typeData
	rand.Read(pkt[32:])
	return pkt
}

func TestObfuscationRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0xef}, 32)
	pkt := fakePacket()
	orig := append([]byte(nil), pkt...)

	obfuscate(pkt, key, 0x5a)
	if bytes.Equal(pkt, orig) {
		t.Fatal("packet was not obfuscated")
	}
	if !bytes.Equal(pkt[32:], orig[32:]) {
		t.Fatal("payload beyond the header must stay unchanged")
	}
	if pkt[1] != 0x5a|obfuscationBit {
		t.Fatalf("reserved byte = %#x, want %#x", pkt[1], 0x5a|obfuscationBit)
	}
	deobfuscate(pkt, key)
	if !bytes.Equal(pkt, orig) {
		t.Fatal("deobfuscate did not restore the original packet")
	}
	if pkt[1] != 0 {
		t.Fatalf("reserved byte must be zeroed after deobfuscation, got %#x", pkt[1])
	}
}

func TestReservedByteFullRandom(t *testing.T) {
	key := bytes.Repeat([]byte{0xef}, 32)
	pkt := fakePacket()
	obfuscate(pkt, key, 0xff)
	if pkt[1] != 0xff {
		t.Fatalf("reserved byte = %#x, want 0xff", pkt[1])
	}
}

// Header lengths per message type, incl. the handshake sizes the relay's DPI would see.
func TestHeaderLen(t *testing.T) {
	cases := map[byte]int{typeInitiation: 148, typeResponse: 92, typeCookie: 64, typeData: 32, 0: 0, 5: 0, 255: 0}
	for typ, want := range cases {
		if got := headerLen(typ); got != want {
			t.Fatalf("headerLen(%d) = %d, want %d", typ, got, want)
		}
	}
}

func TestEveryMessageTypeRoundTrips(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	for _, typ := range []byte{typeInitiation, typeResponse, typeCookie, typeData} {
		pkt := make([]byte, headerLen(typ)+40)
		pkt[0] = typ
		rand.Read(pkt[1:])
		pkt[1] = 0 // real WireGuard packets keep reserved byte 0 at zero; deobfuscate restores it as 0
		orig := append([]byte(nil), pkt...)
		obfuscate(pkt, key, 0x01)
		// Type byte must no longer be a plain WireGuard type on the wire.
		if pkt[0] == typ {
			t.Fatalf("type %d left in clear", typ)
		}
		deobfuscate(pkt, key)
		if !bytes.Equal(pkt, orig) {
			t.Fatalf("type %d did not round-trip", typ)
		}
	}
}

func TestShortPacketsUntouched(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	pkt := []byte{typeInitiation, 0, 0, 0, 1, 2, 3} // shorter than 148
	orig := append([]byte(nil), pkt...)
	obfuscate(pkt, key, 0x11)
	if !bytes.Equal(pkt, orig) {
		t.Fatal("short handshake packet must be sent as-is")
	}
	deobfuscate(pkt, key)
	if !bytes.Equal(pkt, orig) {
		t.Fatal("short packet must be left as-is by deobfuscate")
	}
}

// test_e2e_obfuscation_v1: the relay side deobfuscates with the SERVER key and obfuscates
// its answers with the CLIENT key.
func TestClientAndServerKeysAreDifferent(t *testing.T) {
	serverKey, clientKey := make([]byte, 32), make([]byte, 32)
	rand.Read(serverKey)
	rand.Read(clientKey)
	pkt := fakePacket()
	orig := append([]byte(nil), pkt...)

	obfuscate(pkt, serverKey, 0x7f) // client -> relay
	deobfuscate(pkt, serverKey)     // relay side
	if !bytes.Equal(pkt, orig) {
		t.Fatal("relay could not read a client packet with the server key")
	}

	answer := fakePacket()
	answerOrig := append([]byte(nil), answer...)
	obfuscate(answer, clientKey, 0x7f) // relay -> client
	deobfuscate(answer, clientKey)     // client side
	if !bytes.Equal(answer, answerOrig) {
		t.Fatal("client could not read a relay packet with the client key")
	}
}

func TestParseKey(t *testing.T) {
	raw := make([]byte, 32)
	rand.Read(raw)
	for _, s := range []string{base64.StdEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw)} {
		if _, err := parseKey(s, "server-pub"); err != nil {
			t.Fatalf("parseKey(%q): %v", s, err)
		}
	}
	for _, s := range []string{"", "not base64!!", base64.StdEncoding.EncodeToString(make([]byte, 31))} {
		if _, err := parseKey(s, "server-pub"); err == nil {
			t.Fatalf("parseKey(%q) accepted an invalid key", s)
		}
	}
}
