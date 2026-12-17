package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

type finalDataConn struct {
	data []byte
	read bool
}

func (c *finalDataConn) Read(p []byte) (int, error) {
	if c.read {
		return 0, io.EOF
	}
	c.read = true
	return copy(p, c.data), io.EOF
}
func (c *finalDataConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *finalDataConn) Close() error                     { return nil }
func (c *finalDataConn) LocalAddr() net.Addr              { return nil }
func (c *finalDataConn) RemoteAddr() net.Addr             { return nil }
func (c *finalDataConn) SetDeadline(time.Time) error      { return nil }
func (c *finalDataConn) SetReadDeadline(time.Time) error  { return nil }
func (c *finalDataConn) SetWriteDeadline(time.Time) error { return nil }

func TestParseWaitCommand(t *testing.T) {
	cases := []struct {
		in      string
		pat     string
		timeout int
	}{
		{"wait:login:", "login:", 7},
		{"wait:login:10", "login", 10},
		{"wait:foo:0", "foo", 0},
		{"wait:Password:", "Password:", 7},
	}
	for _, c := range cases {
		p, to := parseWaitCommand(c.in, "wait:", 7)
		if p != c.pat || to != c.timeout {
			t.Errorf("%q => %q,%d; want %q,%d", c.in, p, to, c.pat, c.timeout)
		}
	}
	if got, timeout := parseWaitCommand("command", "wait:", 7); got != "command" || timeout != 7 {
		t.Fatalf("invalid prefix => %q,%d", got, timeout)
	}
}

func TestRingBuffer(t *testing.T) {
	r := NewRingBuffer(8)
	r.Write([]byte("abcdef"))
	r.Write([]byte("ghij"))
	if got := r.String(); got != "cdefghij" {
		t.Fatalf("got %q", got)
	}
	r.Write([]byte("0123456789XYZ"))
	if got := r.String(); got != "6789XYZ"[0:0]+"56789XYZ" {
		t.Fatalf("got %q", got)
	}
	if r.TotalWritten() != 6+4+13 {
		t.Fatalf("total %d", r.TotalWritten())
	}
}

func TestRingBufferZeroSize(t *testing.T) {
	r := NewRingBuffer(0)
	r.Write([]byte("x"))
	if got := r.String(); got != "x" {
		t.Fatalf("got %q", got)
	}
}

func TestReaderLoopFlushesDataReturnedWithEOF(t *testing.T) {
	oldConn, oldOutput := conn, lastOutput
	defer func() { conn, lastOutput = oldConn, oldOutput }()

	c := &finalDataConn{data: []byte("tail")}
	conn = c
	lastOutput = NewRingBuffer(64)
	readerLoop(c)
	if got := lastOutput.String(); got != "tail" {
		t.Fatalf("got %q", got)
	}
	select {
	case <-serverDisconnect:
	default:
	}
}

func TestReaderLoopEmitsPartialLineImmediatelyWithColorRules(t *testing.T) {
	oldConn, oldOutput, oldStdout := conn, lastOutput, os.Stdout
	colorRulesMutex.Lock()
	oldRules := colorRules
	colorRules = []CompiledRule{
		{Re: regexp.MustCompile(`ERR`), GroupColors: []string{ColorRed}},
		{Re: regexp.MustCompile(`Router#`), GroupColors: []string{ColorGreen}},
	}
	colorRulesMutex.Unlock()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w

	defer func() {
		os.Stdout = oldStdout
		_ = w.Close()
		_ = r.Close()
		colorRulesMutex.Lock()
		colorRules = oldRules
		colorRulesMutex.Unlock()
		conn, lastOutput = oldConn, oldOutput
		select {
		case <-serverDisconnect:
		default:
		}
	}()

	client, server := net.Pipe()
	conn = client
	lastOutput = NewRingBuffer(1024)

	outCh := make(chan string, 8)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 1024)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				outCh <- string(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		readerLoop(client)
	}()

	waitForOut := func(substr string) string {
		t.Helper()
		var collected strings.Builder
		deadline := time.After(2 * time.Second)
		for {
			if strings.Contains(collected.String(), substr) {
				return collected.String()
			}
			select {
			case chunk, ok := <-outCh:
				if !ok {
					t.Fatalf("stdout closed before seeing %q; got %q", substr, collected.String())
				}
				collected.WriteString(chunk)
			case <-deadline:
				t.Fatalf("timed out waiting for %q; got %q", substr, collected.String())
			}
		}
	}

	if _, err := server.Write([]byte("ERR line\r\nRouter# ")); err != nil {
		t.Fatal(err)
	}
	got := waitForOut(ColorGreen + "Router#" + ColorReset + " ")
	if !strings.Contains(got, ColorRed+"ERR"+ColorReset+" line\r\n") {
		t.Fatalf("expected colored ERR line, got %q", got)
	}

	// Simulate interactive echo / device history recall without trailing newline.
	if _, err := server.Write([]byte("show version")); err != nil {
		t.Fatal(err)
	}
	waitForOut("show version")

	_ = server.Close()
	<-loopDone
	_ = w.Close()
	<-readDone
}

func TestReadLineInteractiveHistory(t *testing.T) {
	history := []string{"status", "connect router"}

	input := make(chan []byte, 10)
	input <- []byte{27, '[', 'A'} // connect router
	input <- []byte{27, '[', 'A'} // status
	input <- []byte{27, '[', 'A'} // stay at status
	input <- []byte{27, '[', 'B'} // connect router
	input <- []byte{'\r'}
	close(input)

	line, ok := readLineInteractive(input, &history)
	if !ok || line != "connect router" {
		t.Fatalf("got %q, ok=%v; want %q", line, ok, "connect router")
	}

	// SS3 and split ESC sequences + down past end resets to empty line.
	input2 := make(chan []byte, 10)
	input2 <- []byte{27}
	input2 <- []byte{'O', 'A'}     // connect router
	input2 <- []byte{27, '[', 'B'} // empty
	input2 <- []byte{27}           // split ESC
	input2 <- []byte{'[', 'A'}     // connect router
	input2 <- []byte{27, 'O', 'A'} // status
	input2 <- []byte{'\r'}
	close(input2)

	line2, ok2 := readLineInteractive(input2, &history)
	if !ok2 || line2 != "status" {
		t.Fatalf("got %q, ok=%v; want %q", line2, ok2, "status")
	}
}

func TestNormalizeInput(t *testing.T) {
	got := normalizeInput([]byte{'a', '\r', 0x7f, IAC})
	want := []byte{'a', '\r', '\n', 0x08, IAC, IAC}
	if string(got) != string(want) {
		t.Fatalf("got %v", got)
	}
}

func TestNormalizeAddr(t *testing.T) {
	for in, want := range map[string]string{
		"host": "host:23", "host:2323": "host:2323", "::1": "[::1]:23", "[::1]:99": "[::1]:99",
	} {
		if got := normalizeAddr(in, "23"); got != want {
			t.Errorf("%s => %s want %s", in, got, want)
		}
	}
}

func TestParseCSIIncomplete(t *testing.T) {
	if _, _, _, ok := parseCSI(nil, 0); ok {
		t.Fatal("empty CSI input reported as complete")
	}
	if _, _, _, ok := parseCSI([]byte{27, '[', '1'}, 0); ok {
		t.Fatal("incomplete CSI sequence reported as complete")
	}

	params, final, next, ok := parseCSI([]byte{27, '[', '1', '~'}, 0)
	if !ok || params != "1" || final != '~' || next != 3 {
		t.Fatalf("parsed CSI as %q,%q,%d,%v", params, final, next, ok)
	}
}

func TestReadLineInteractivePreservesSplitCSI(t *testing.T) {
	input := make(chan []byte, 2)
	input <- []byte{27}
	input <- []byte{'[', 'D', 'a', '\r'}
	close(input)

	line, ok := readLineInteractive(input, &[]string{})
	if !ok || line != "a" {
		t.Fatalf("read line = %q, ok=%v", line, ok)
	}
}

func TestReadLineInteractivePreservesSplitUTF8(t *testing.T) {
	input := make(chan []byte, 2)
	input <- []byte{0xd0}
	input <- []byte{0x90, '\r'}
	close(input)

	line, ok := readLineInteractive(input, &[]string{})
	if !ok || line != "А" {
		t.Fatalf("read line = %q, ok=%v", line, ok)
	}
}

func TestLoadFullConfigClearsCacheWhenFileMissing(t *testing.T) {
	oldPath, oldCache, oldLoaded := configPath, configCache, configLoaded
	defer func() {
		configPath, configCache, configLoaded = oldPath, oldCache, oldLoaded
	}()

	configPath = filepath.Join(t.TempDir(), "missing.json")
	configCache = ConfigFile{Hosts: []HostConfig{{Host: "stale.example"}}}
	configLoaded = false

	loadFullConfig()
	if len(configCache.Hosts) != 0 {
		t.Fatalf("stale config remained after missing file: %+v", configCache.Hosts)
	}
}

func TestHostConfigPreservesExplicitZeroValues(t *testing.T) {
	var cfg HostConfig
	if err := json.Unmarshal([]byte(`{"host":"example","keepalive":0,"wait_timeout":0}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.KeepAlive == nil || *cfg.KeepAlive != 0 {
		t.Fatalf("keepalive = %#v", cfg.KeepAlive)
	}
	if cfg.WaitTimeout == nil || *cfg.WaitTimeout != 0 {
		t.Fatalf("wait_timeout = %#v", cfg.WaitTimeout)
	}
}

// wait не должен срабатывать на старый вывод.
func TestWaitIgnoresOldOutput(t *testing.T) {
	lastOutput = NewRingBuffer(8192)
	lastOutput.Write([]byte("login: "))
	snap := lastOutput.TotalWritten()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if waitFor(ctx, func(s string) bool { return strings.Contains(s, "login:") }, snap, 1) {
		t.Fatal("matched old output")
	}
	go func() { time.Sleep(150 * time.Millisecond); lastOutput.Write([]byte("Password: ")) }()
	if !waitFor(ctx, func(s string) bool { return strings.Contains(s, "Password:") }, snap, 2) {
		t.Fatal("did not match new output")
	}
}

// Сценарий on_connect с реальным сокетом.
func TestOnConnectScript(t *testing.T) {
	lastOutput = NewRingBuffer(8192)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	got := make(chan string, 4)
	go func() {
		s, err := ln.Accept()
		if err != nil {
			return
		}
		defer s.Close()
		s.Write([]byte("login: "))
		buf := make([]byte, 64)
		n, _ := s.Read(buf)
		got <- string(buf[:n])
		s.Write([]byte("Password: "))
		n, _ = s.Read(buf)
		got <- string(buf[:n])
	}()
	addr = ln.Addr().String()
	if err := connect(); err != nil {
		t.Fatal(err)
	}
	defer closeConn()
	startOnConnect([]string{"wait:login:5", "user", "wait:Password:5", "pass"})
	for _, want := range []string{"user\r\n", "pass\r\n"} {
		select {
		case g := <-got:
			if g != want {
				t.Fatalf("got %q want %q", g, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timeout")
		}
	}
}
