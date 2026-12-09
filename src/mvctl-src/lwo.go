package main

import (
	"log"
	"math/rand/v2"
	"net"
	"sync/atomic"
)

// LWO (Lightweight WireGuard Obfuscation) v1, ported from
// mullvad/mullvadvpn-app tunnel-obfuscation/src/lwo/mod.rs.
//
// Client -> relay: XOR the type-specific header with the RELAY's WireGuard public key,
// then set reserved byte 0 to random|0x80.
// Relay -> client: the relay XORs with the CLIENT's WireGuard public key; the client undoes that
// and zeroes reserved byte 0. The header type is recovered as byte0 ^ key[0].
const (
	lwoInitiation = 1
	lwoResponse   = 2
	lwoCookie     = 3
	lwoData       = 4
	lwoBit        = 0x80
	maxPacket     = 65535
)

func lwoHeaderLen(t byte) int {
	switch t {
	case lwoInitiation:
		return 148
	case lwoResponse:
		return 92
	case lwoCookie:
		return 64
	case lwoData:
		return 32
	}
	return 0
}

func lwoXor(b, key []byte) {
	for i := range b {
		b[i] ^= key[i%len(key)]
	}
}

func lwoObfuscate(pkt, key []byte, random byte) {
	if len(pkt) == 0 {
		return
	}
	n := lwoHeaderLen(pkt[0])
	if n == 0 || len(pkt) < n {
		return
	}
	lwoXor(pkt[:n], key)
	pkt[1] = random | lwoBit
}

func lwoDeobfuscate(pkt, key []byte) {
	if len(pkt) == 0 {
		return
	}
	n := lwoHeaderLen(pkt[0] ^ key[0])
	if n == 0 || len(pkt) < n {
		return
	}
	lwoXor(pkt[:n], key)
	pkt[1] = 0
}

// LwoForwarder listens for plain WireGuard packets from the local WireGuard client and relays
// them to the Mullvad relay with LWO applied. One forwarder, one relay.
type LwoForwarder struct {
	listen, server       string
	serverKey, clientKey []byte
	version              int
	lg                   *log.Logger

	clientConn, serverConn *net.UDPConn
	serverAddr             *net.UDPAddr
	client                 atomic.Pointer[net.UDPAddr]
	ToServer, FromServer   atomic.Uint64
}

func NewLwoForwarder(listen, server string, serverKey, clientKey []byte, lg *log.Logger) *LwoForwarder {
	return &LwoForwarder{listen: listen, server: server, serverKey: serverKey, clientKey: clientKey, version: 1, lg: lg}
}

func NewLwoForwarderV2(listen, server string, serverKey []byte, lg *log.Logger) *LwoForwarder {
	return &LwoForwarder{listen: listen, server: server, serverKey: serverKey, version: 2, lg: lg}
}

func (f *LwoForwarder) Start() error {
	la, err := net.ResolveUDPAddr("udp", f.listen)
	if err != nil {
		return err
	}
	if f.clientConn, err = net.ListenUDP("udp", la); err != nil {
		return err
	}
	if f.serverConn, err = net.ListenUDP("udp", &net.UDPAddr{}); err != nil {
		f.clientConn.Close()
		return err
	}
	if f.serverAddr, err = net.ResolveUDPAddr("udp", f.server); err != nil {
		f.Close()
		return err
	}
	go f.pumpClient()
	go f.pumpServer()
	return nil
}

func (f *LwoForwarder) Close() {
	if f.clientConn != nil {
		f.clientConn.Close()
	}
	if f.serverConn != nil {
		f.serverConn.Close()
	}
}

func (f *LwoForwarder) pumpClient() {
	buf := make([]byte, maxPacket)
	for {
		n, from, err := f.clientConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		cp := *from
		f.client.Store(&cp)
		pkt := buf[:n]
		if f.version == 2 {
			padded, err := lwoV2Pad(pkt)
			if err != nil {
				f.lg.Printf("lwo2: padding: %v", err)
				continue
			}
			if padded != nil {
				pkt = padded
			}
			lwoV2Obfuscate(pkt, f.serverKey)
		} else {
			lwoObfuscate(pkt, f.serverKey, byte(rand.IntN(256)))
		}
		if _, err := f.serverConn.WriteToUDP(pkt, f.serverAddr); err != nil {
			f.lg.Printf("lwo: send to relay: %v", err)
		}
		f.ToServer.Add(1)
	}
}

func (f *LwoForwarder) pumpServer() {
	buf := make([]byte, maxPacket)
	for {
		n, from, err := f.serverConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !from.IP.Equal(f.serverAddr.IP) || from.Port != f.serverAddr.Port {
			continue
		}
		if n == 0 {
			continue
		}
		pkt := buf[:n]
		if f.version == 2 {
			verdict, trimTo := lwoV2Deobfuscate(pkt, f.serverKey)
			if verdict == lwoV2Invalid {
				continue
			}
			pkt = pkt[:trimTo]
		} else {
			lwoDeobfuscate(pkt, f.clientKey)
		}
		if dst := f.client.Load(); dst != nil {
			if _, err := f.clientConn.WriteToUDP(pkt, dst); err == nil {
				f.FromServer.Add(1)
			}
		}
	}
}
