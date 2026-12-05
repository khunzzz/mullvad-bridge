// Command lwo-proxy applies Mullvad's LWO (Lightweight WireGuard Obfuscation) v1 to the
// WireGuard traffic of a plain WireGuard client, so it can reach a Mullvad relay from a
// censored network without the Mullvad app.
//
//	WireGuard client --plain UDP--> lwo-proxy (-listen) --obfuscated UDP--> Mullvad relay (-server)
//
// It is a port of tunnel-obfuscation/src/lwo/mod.rs (LwoVersion::V1) from
// github.com/mullvad/mullvadvpn-app:
//
//	outgoing packet: XOR the type-specific header with the SERVER public key, then set
//	                  reserved byte 0 to (random | 0x80)
//	incoming packet: recover the type with byte0 ^ clientKey[0], XOR the header with the
//	                 CLIENT public key, then zero reserved byte 0
//
// Header sizes: handshake initiation 148, handshake response 92, cookie reply 64,
// data packet 32 (16-byte header + first 16 bytes of payload). A packet shorter than its
// header is left untouched, exactly like the original.
package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"time"
)

const (
	typeInitiation = 1
	typeResponse   = 2
	typeCookie     = 3
	typeData       = 4
	obfuscationBit = 0x80
	maxPacket      = 65535
	keyLen         = 32
)

func headerLen(msgType byte) int {
	switch msgType {
	case typeInitiation:
		return 148
	case typeResponse:
		return 92
	case typeCookie:
		return 64
	case typeData:
		return 32
	}
	return 0
}

func xorBytes(b, key []byte) {
	for i := range b {
		b[i] ^= key[i%len(key)]
	}
}

func obfuscate(pkt, key []byte, random byte) {
	if len(pkt) == 0 {
		return
	}
	n := headerLen(pkt[0])
	if n == 0 || len(pkt) < n {
		return
	}
	xorBytes(pkt[:n], key)
	pkt[1] = random | obfuscationBit
}

func deobfuscate(pkt, key []byte) {
	if len(pkt) == 0 {
		return
	}
	n := headerLen(pkt[0] ^ key[0])
	if n == 0 || len(pkt) < n {
		return
	}
	xorBytes(pkt[:n], key)
	pkt[1] = 0
}

func parseKey(s, name string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("-%s is required", name)
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if k, err := enc.DecodeString(s); err == nil {
			if len(k) != keyLen {
				return nil, fmt.Errorf("-%s must decode to %d bytes, got %d", name, keyLen, len(k))
			}
			return k, nil
		}
	}
	return nil, fmt.Errorf("-%s is not valid base64", name)
}

type counters struct {
	toServer, fromServer, dropped atomic.Uint64
}

func main() {
	listen := flag.String("listen", "127.0.0.1:51820", "UDP address for plain WireGuard packets from the local client")
	server := flag.String("server", "", "Mullvad relay LWO endpoint (ip:port; a literal IP avoids DNS)")
	serverPub := flag.String("server-pub", "", `base64 "public_key" of the relay from the Mullvad relay list`)
	clientPub := flag.String("client-pub", "", "base64 public key of your WireGuard key: echo <PrivateKey> | wg pubkey")
	verbose := flag.Bool("v", false, "log a status line every 30s and every relayed handshake initiation")
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	serverKey, err := parseKey(*serverPub, "server-pub")
	if err != nil {
		log.Fatalf("%v", err)
	}
	clientKey, err := parseKey(*clientPub, "client-pub")
	if err != nil {
		log.Fatalf("%v", err)
	}
	if *server == "" {
		log.Fatal("-server is required")
	}
	serverAddr, err := net.ResolveUDPAddr("udp", *server)
	if err != nil {
		log.Fatalf("resolve -server: %v", err)
	}
	listenAddr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		log.Fatalf("resolve -listen: %v", err)
	}

	clientConn, err := net.ListenUDP("udp", listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", listenAddr, err)
	}
	// Separate socket towards the relay: wildcard-bound, so it works for non-loopback relays.
	serverConn, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		log.Fatalf("open upstream socket: %v", err)
	}

	var clientAddr atomic.Pointer[net.UDPAddr]
	var c counters

	go func() {
		buf := make([]byte, maxPacket)
		for {
			n, from, err := clientConn.ReadFromUDP(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				log.Printf("read from client: %v", err)
				continue
			}
			if n == 0 {
				continue
			}
			cp := *from
			clientAddr.Store(&cp)
			pkt := buf[:n]
			if *verbose && pkt[0] == typeInitiation && n == 148 {
				log.Printf("client %s: handshake initiation -> relay %s", from, serverAddr)
			}
			obfuscate(pkt, serverKey, byte(rand.IntN(256)))
			if _, err := serverConn.WriteToUDP(pkt, serverAddr); err != nil {
				log.Printf("send to relay: %v", err)
				continue
			}
			c.toServer.Add(1)
		}
	}()

	if *verbose {
		go func() {
			var lastTo, lastFrom uint64
			for range time.Tick(30 * time.Second) {
				to, from, dr := c.toServer.Load(), c.fromServer.Load(), c.dropped.Load()
				log.Printf("relay %s: %d packets to relay (+%d), %d from relay (+%d), %d ignored", serverAddr, to, to-lastTo, from, from-lastFrom, dr)
				lastTo, lastFrom = to, from
			}
		}()
	}

	buf := make([]byte, maxPacket)
	log.Printf("lwo-proxy: plain WireGuard on %s -> obfuscated to %s", listenAddr, serverAddr)
	for {
		n, from, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("read from relay: %v", err)
			continue
		}
		// The relay answers from the endpoint we send to; anything else is ignored.
		if !from.IP.Equal(serverAddr.IP) || from.Port != serverAddr.Port {
			c.dropped.Add(1)
			continue
		}
		if n == 0 {
			continue
		}
		pkt := buf[:n]
		deobfuscate(pkt, clientKey)
		dst := clientAddr.Load()
		if dst == nil {
			c.dropped.Add(1)
			continue
		}
		if _, err := clientConn.WriteToUDP(pkt, dst); err != nil {
			log.Printf("send to client: %v", err)
			continue
		}
		c.fromServer.Add(1)
	}
}
