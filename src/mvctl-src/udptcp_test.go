package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestUDPOverTCPRoundTrip(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan string, 1)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		var header [2]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			serverErr <- err
			return
		}
		payload := make([]byte, binary.BigEndian.Uint16(header[:]))
		if _, err := io.ReadFull(conn, payload); err != nil {
			serverErr <- err
			return
		}
		received <- string(payload)
		serverErr <- writeTCPFrame(conn, []byte("pong"))
	}()

	forwarder, err := StartUDPOverTCP("127.0.0.1:0", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer forwarder.Close()
	remote, err := net.ResolveUDPAddr("udp", forwarder.Addr())
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUDP("udp", nil, remote)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := <-received; got != "ping" {
		t.Fatalf("server received %q", got)
	}
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 16)
	n, err := client.Read(buffer)
	if err != nil || string(buffer[:n]) != "pong" {
		t.Fatalf("client received %q, err %v", buffer[:n], err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}
