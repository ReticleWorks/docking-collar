// Package natstest starts a real nats-server with JetStream for tests.
package natstest

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"
)

// Binary is the server executable looked up on PATH (override with NATS_SERVER_BIN).
func Binary() string {
	if bin := os.Getenv("NATS_SERVER_BIN"); bin != "" {
		return bin
	}
	path, err := exec.LookPath("nats-server")
	if err != nil {
		return ""
	}
	return path
}

// StartServer listens on the requested port using the supplied JetStream
// directory. Its stop function is idempotent so tests can reuse both on restart.
func StartServer(t testing.TB, port int, dir string) (stop func()) {
	t.Helper()
	bin := Binary()
	if bin == "" {
		if os.Getenv("REQUIRE_NATS") != "" {
			t.Fatal("nats-server binary required (REQUIRE_NATS) but not found")
		}
		t.Skip("nats-server binary not found; install it or set NATS_SERVER_BIN")
	}
	cmd := exec.Command(bin, "-js", "-a", "127.0.0.1", "-p", fmt.Sprint(port), "-sd", dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop = sync.OnceFunc(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})
	t.Cleanup(stop)
	deadline := time.After(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return stop
		}
		select {
		case err := <-done:
			// Restore the result for cleanup after Fatalf.
			done <- err
			t.Fatalf("nats-server exited during startup: %v", err)
		case <-deadline:
			t.Fatal("nats-server did not start")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func FreePort(t testing.TB) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
