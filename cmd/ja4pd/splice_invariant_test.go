// Copyright (c) 2026 JA4proxy Authors. All rights reserved.
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"pgregory.net/rapid"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/testutil/tlsfixture"
	tlsparse "github.com/seanpor/ja4proxy/internal/tls"
)

func setupSpliceTestProxy(t *testing.T, backendAddr string) (*proxy, *miniredis.Miniredis, *config.Config, net.Listener) {
	t.Helper()
	prx, mr, cfg := newTestProxy(t)
	host, portStr, _ := net.SplitHostPort(backendAddr)
	port, _ := strconv.Atoi(portStr)
	cfg.Proxy.BackendHost = host
	cfg.Proxy.BackendPort = config.FlexInt(port)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go prx.handleConn(context.Background(), conn)
		}
	}()

	return prx, mr, cfg, ln
}

// INV-SPLICE-001: Homomorphic Stream Partitioning
func TestInvariant_Splice_HomomorphicChunkSlicingAndReplay(t *testing.T) {
	echoAddr, cleanupEcho := startEchoServer(t)
	defer cleanupEcho()

	prx, mr, _, listener := setupSpliceTestProxy(t, echoAddr)
	defer mr.Close()
	defer listener.Close()

	spec := tlsfixture.Spec{SNI: "example.com"}
	hello := tlsfixture.Build(spec)

	rapid.Check(t, func(t *rapid.T) {
		appData := rapid.SliceOfN(rapid.Byte(), 512, 4096).Draw(t, "appData")
		fullPayload := append(append([]byte(nil), hello...), appData...)

		chunkSizes := []int{1, 7, 64, 512, 1460}
		chunkSize := rapid.SampledFrom(chunkSizes).Draw(t, "chunkSize")

		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatalf("Dial failed: %v", err)
		}

		writerDone := make(chan struct{})
		go func() {
			defer close(writerDone)
			for i := 0; i < len(fullPayload); i += chunkSize {
				end := i + chunkSize
				if end > len(fullPayload) {
					end = len(fullPayload)
				}
				if _, werr := conn.Write(fullPayload[i:end]); werr != nil {
					return
				}
				time.Sleep(50 * time.Microsecond)
			}
		}()
		defer func() {
			_ = conn.Close()
			<-writerDone
		}()

		received := make([]byte, len(fullPayload))
		_, err = io.ReadFull(conn, received)
		if err != nil {
			t.Fatalf("Read failed for chunk size %d: %v", chunkSize, err)
		}

		if !bytes.Equal(received, fullPayload) {
			t.Fatalf("Stream corrupted for chunk size %d: got %d bytes, want %d", chunkSize, len(received), len(fullPayload))
		}
	})
	_ = prx
}

// INV-SPLICE-002: Lossless ClientHello Replay
func TestInvariant_Splice_LosslessClientHelloReplay(t *testing.T) {
	echoAddr, cleanupEcho := startEchoServer(t)
	defer cleanupEcho()

	prx, mr, _, listener := setupSpliceTestProxy(t, echoAddr)
	defer mr.Close()
	defer listener.Close()

	rapid.Check(t, func(t *rapid.T) {
		spec := tlsfixture.GenSpec().Draw(t, "tlsSpec")
		hello := tlsfixture.Build(spec)

		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatalf("Dial failed: %v", err)
		}
		defer conn.Close()

		_, err = conn.Write(hello)
		if err != nil {
			t.Fatalf("Write failed: %v", err)
		}

		buf := make([]byte, len(hello))
		_, err = io.ReadFull(conn, buf)
		if err != nil {
			t.Fatalf("Read failed: %v", err)
		}

		if !bytes.Equal(buf, hello) {
			t.Fatalf("ClientHello replay byte mismatch: got %x, want %x", buf[:16], hello[:16])
		}
	})
	_ = prx
}

// INV-SPLICE-003: Backpressure Buffer Bounding
func TestInvariant_Splice_BackpressureBufferBounding(t *testing.T) {
	stalledLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen stalled backend failed: %v", err)
	}
	releaseCh := make(chan struct{})
	var stallMu sync.Mutex
	var stallConns []net.Conn
	var stallWG sync.WaitGroup
	stallWG.Add(1)
	go func() {
		defer stallWG.Done()
		for {
			c, aerr := stalledLn.Accept()
			if aerr != nil {
				return
			}
			stallMu.Lock()
			stallConns = append(stallConns, c)
			stallMu.Unlock()
			stallWG.Add(1)
			go func(conn net.Conn) {
				defer stallWG.Done()
				defer conn.Close()
				<-releaseCh
			}(c)
		}
	}()
	defer func() {
		close(releaseCh)
		_ = stalledLn.Close()
		stallMu.Lock()
		for _, c := range stallConns {
			_ = c.Close()
		}
		stallMu.Unlock()
		stallWG.Wait()
	}()

	prx, mr, cfg, listener := setupSpliceTestProxy(t, stalledLn.Addr().String())
	defer mr.Close()
	defer listener.Close()
	cfg.Proxy.BufferSize = 4096

	spec := tlsfixture.Spec{}
	hello := tlsfixture.Build(spec)

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	_, err = conn.Write(hello)
	if err != nil {
		t.Fatalf("Write ClientHello failed: %v", err)
	}

	_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	bigChunk := make([]byte, 64*1024)
	writtenTotal := 0
	for i := 0; i < 200; i++ {
		n, werr := conn.Write(bigChunk)
		writtenTotal += n
		if werr != nil {
			break
		}
	}
	if writtenTotal >= 8*1024*1024 {
		t.Fatalf("Backpressure failed: allowed excessive write to stalled backend: %d bytes", writtenTotal)
	}
	_ = prx
}

// INV-SPLICE-004: Non-TLS Lockdown Fail-Closed
func TestInvariant_Splice_NonTLSProtocolLockdownFailClosed(t *testing.T) {
	echoAddr, cleanupEcho := startEchoServer(t)
	defer cleanupEcho()

	prx, mr, cfg, listener := setupSpliceTestProxy(t, echoAddr)
	defer mr.Close()
	defer listener.Close()
	enforce := true
	cfg.Security.EnforceTLSRecord = &enforce

	rapid.Check(t, func(t *rapid.T) {
		nonTLSHeader := rapid.SampledFrom([][]byte{
			[]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
			[]byte("SSH-2.0-OpenSSH_8.9\r\n"),
			{0x00, 0x01, 0x02, 0x03, 0x04},
		}).Draw(t, "nonTLSHeader")

		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatalf("Dial failed: %v", err)
		}
		defer conn.Close()

		_, _ = conn.Write(nonTLSHeader)

		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		out := make([]byte, 100)
		n, err := conn.Read(out)
		if n > 0 {
			t.Fatalf("Non-TLS payload was forwarded despite lockdown: %d bytes read (%q)", n, out[:n])
		}
		if err == nil {
			t.Fatalf("Expected connection to be closed by proxy under non-TLS lockdown")
		}
	})
	_ = prx
}

// INV-SPLICE-005: Multi-record >16 KiB ClientHello split across adversarial boundaries.
func TestInvariant_Splice_MultiRecordLargeClientHelloParity(t *testing.T) {
	echoAddr, cleanupEcho := startEchoServer(t)
	defer cleanupEcho()

	prx, mr, _, listener := setupSpliceTestProxy(t, echoAddr)
	defer mr.Close()
	defer listener.Close()

	hello := buildMultiRecordClientHelloSeed("multi-pq.example.com", 20000)
	origInfo, err := tlsparse.ParseClientHello(hello)
	if err != nil {
		t.Fatalf("seed multi-record ClientHello failed ParseClientHello: %v", err)
	}
	origJA4 := tlsparse.ComputeJA4(origInfo)

	// Append a trailing TLS application-data record to exercise post-ClientHello splice.
	appPayload := []byte{0x17, 0x03, 0x03, 0x00, 0x08, 'a', 'p', 'p', '-', 'd', 'a', 't', 'a'}
	fullPayload := append(append([]byte(nil), hello...), appPayload...)

	cutSets := [][]int{
		{2, 5, 16389, 16391, 16394},
		{1, 3, 16388, 16389, 16390, 16391, len(hello)},
		{len(hello) + 1},
	}

	for _, cuts := range cutSets {
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatalf("Dial failed: %v", err)
		}
		writerDone := make(chan struct{})
		go func(cuts []int) {
			defer close(writerDone)
			prev := 0
			for _, c := range cuts {
				if c <= prev || c > len(fullPayload) {
					continue
				}
				if _, werr := conn.Write(fullPayload[prev:c]); werr != nil {
					return
				}
				time.Sleep(500 * time.Microsecond)
				prev = c
			}
			if prev < len(fullPayload) {
				_, _ = conn.Write(fullPayload[prev:])
			}
		}(cuts)

		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		received := make([]byte, len(fullPayload))
		_, err = io.ReadFull(conn, received)
		_ = conn.Close()
		<-writerDone
		if err != nil {
			t.Fatalf("ReadFull failed for cuts %v: %v", cuts, err)
		}
		if !bytes.Equal(received, fullPayload) {
			t.Fatalf("byte mismatch for cuts %v: got %d bytes, want %d", cuts, len(received), len(fullPayload))
		}
		gotInfo, perr := tlsparse.ParseClientHello(received[:len(hello)])
		if perr != nil {
			t.Fatalf("echoed ClientHello failed ParseClientHello for cuts %v: %v", cuts, perr)
		}
		if gotInfo.SNI != origInfo.SNI {
			t.Fatalf("SNI mismatch for cuts %v: got %q, want %q", cuts, gotInfo.SNI, origInfo.SNI)
		}
		if gotJA4 := tlsparse.ComputeJA4(gotInfo); gotJA4 != origJA4 {
			t.Fatalf("JA4 mismatch for cuts %v: got %q, want %q", cuts, gotJA4, origJA4)
		}
	}
	_ = prx
}
