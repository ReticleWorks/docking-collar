// Package natstest starts a real nats-server with JetStream for integration
// tests. It runs the installed binary, so the behaviour under test is the
// server's own: fences, atomic batches, per-message TTL and schedules.
package natstest

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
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

// Start runs a JetStream server on a random loopback port and returns a
// connected client with the message streams provisioned. The test fails (not
// skips) when the binary is absent and REQUIRE_NATS is set.
func Start(t testing.TB) (*natsclient.Client, string) {
	t.Helper()
	port := FreePort(t)
	StartServer(t, port, t.TempDir())
	url := fmt.Sprintf("nats://127.0.0.1:%d", port)
	client, err := natsclient.Connect(natsclient.Config{URL: url, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// The messaging stream topology, in memory.
	for _, spec := range []natsclient.StreamSpec{
		{Name: "SCH", Subjects: []string{"sched.>", "fire.>"}, AllowSchedules: true},
		{Name: "INBOX", Subjects: []string{"dm.>", "outcome.>"}, AllowMsgTTL: true, AllowAtomic: true, AllowDirect: true,
			Sources: []natsclient.SourceSpec{{Stream: "SCH", TransformFrom: "fire.>", TransformTo: "timeout.>"}}},
		{Name: "TOPIC", Subjects: []string{"topic.>", "platform.>", "card.>"}, AllowMsgTTL: true,
			Sources: []natsclient.SourceSpec{{Stream: "INBOX", TransformFrom: "outcome._topic.>", TransformTo: ">"}}},
		{Name: "DLQ", Subjects: []string{"$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.>", "$JS.EVENT.ADVISORY.CONSUMER.MSG_TERMINATED.>", "wake.dead.>", "alert.>"}},
	} {
		if err := client.Provision(ctx, spec); err != nil {
			t.Fatalf("provision %s: %v", spec.Name, err)
		}
	}
	return client, url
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
