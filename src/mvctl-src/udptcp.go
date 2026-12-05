package main

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"
)

type UDPOverTCP struct {
	udp       *net.UDPConn
	tcp       net.Conn
	client    *net.UDPAddr
	done      chan struct{}
	closeOnce sync.Once
	errMu     sync.RWMutex
	err       error
}

func StartUDPOverTCP(listenAddr, remoteAddr string) (*UDPOverTCP, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tcp, err := dialer.Dial("tcp", remoteAddr)
	if err != nil {
		_ = udp.Close()
		return nil, err
	}
	if conn, ok := tcp.(*net.TCPConn); ok {
		_ = conn.SetNoDelay(true)
		_ = conn.SetKeepAlive(true)
		_ = conn.SetKeepAlivePeriod(30 * time.Second)
	}
	f := &UDPOverTCP{udp: udp, tcp: tcp, done: make(chan struct{})}
	go f.run()
	return f, nil
}

func (f *UDPOverTCP) Addr() string {
	return f.udp.LocalAddr().String()
}

func (f *UDPOverTCP) run() {
	buffer := make([]byte, 65535)
	n, client, err := f.udp.ReadFromUDP(buffer)
	if err != nil {
		f.finish(err)
		return
	}
	f.client = client
	go func() {
		f.finish(f.tcpToUDP())
	}()
	f.finish(f.udpToTCP(buffer[:n], buffer))
}

func (f *UDPOverTCP) udpToTCP(first []byte, buffer []byte) error {
	packet := first
	for {
		if err := writeTCPFrame(f.tcp, packet); err != nil {
			return err
		}
		n, _, err := f.udp.ReadFromUDP(buffer)
		if err != nil {
			return err
		}
		packet = buffer[:n]
	}
}

func (f *UDPOverTCP) tcpToUDP() error {
	var header [2]byte
	buffer := make([]byte, 65535)
	for {
		if _, err := io.ReadFull(f.tcp, header[:]); err != nil {
			return err
		}
		size := int(binary.BigEndian.Uint16(header[:]))
		if _, err := io.ReadFull(f.tcp, buffer[:size]); err != nil {
			return err
		}
		if _, err := f.udp.WriteToUDP(buffer[:size], f.client); err != nil {
			return err
		}
	}
}

func writeTCPFrame(w io.Writer, packet []byte) error {
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(packet)))
	if err := writeFull(w, header[:]); err != nil {
		return err
	}
	return writeFull(w, packet)
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func (f *UDPOverTCP) finish(err error) {
	f.closeOnce.Do(func() {
		if err != nil {
			f.errMu.Lock()
			f.err = err
			f.errMu.Unlock()
		}
		_ = f.udp.Close()
		_ = f.tcp.Close()
		close(f.done)
	})
}

func (f *UDPOverTCP) Exited() bool {
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}

func (f *UDPOverTCP) Err() string {
	f.errMu.RLock()
	defer f.errMu.RUnlock()
	if f.err == nil {
		return "ok"
	}
	return f.err.Error()
}

func (f *UDPOverTCP) Close() {
	f.finish(nil)
}
