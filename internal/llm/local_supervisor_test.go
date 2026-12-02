/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
)

// stubBinary is the path to the compiled llamastub helper, populated
// once per test process by TestMain. Empty when the build was skipped
// (no Go toolchain available — see TestMain).
var stubBinary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "llamastub-")
	if err != nil {
		// Fall back to running tests without the stub. Subprocess tests
		// will t.Skip themselves.
		os.Exit(m.Run())
	}
	defer os.RemoveAll(dir)

	bin := filepath.Join(dir, "llamastub")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, "./testhelper/llamastub")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		// Toolchain missing or build failed. Subprocess tests skip.
		os.Exit(m.Run())
	}
	stubBinary = bin
	os.Exit(m.Run())
}

func requireStub(t *testing.T) {
	t.Helper()
	if stubBinary == "" {
		t.Skip("llamastub not built (go toolchain unavailable in this environment)")
	}
}

func discardLogger(t *testing.T) *slog.Logger {
	t.Helper()
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

func makeStubSupervisorCfg(t *testing.T, extraArgs ...string) SupervisorConfig {
	t.Helper()
	// model file just needs to exist so the supervisor's exec.Command
	// argv looks plausible — llamastub ignores --model.
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "fake.gguf")
	if err := os.WriteFile(modelPath, []byte("not a real gguf"), 0o600); err != nil {
		t.Fatal(err)
	}
	return SupervisorConfig{
		BinaryPath: stubBinary,
		Host:       "127.0.0.1",
		Port:       0,
		// 30s, not the 5s the previous default suggested: under heavy
		// `make test` parallelism the kernel's spawn budget plus the
		// pickEphemeralPort close/rebind race (which can force one
		// restart cycle costing the supervisor's ~1–2s backoff) can
		// bump first-/health-200 well past 5s on a contended host. The
		// supervisor's own production default is 60s; this is just
		// trimming for test speed without making the budget hostile to
		// concurrent CI runs. Tests that exercise startup-budget
		// failure (TestSupervisor_StartupTimeout) override this to a
		// short value locally.
		StartupTimeout: 30 * time.Second,
		Model: config.LocalModelConfig{
			ID:            "stub-model",
			ModelPath:     modelPath,
			ContextWindow: 4096,
			ExtraArgs:     extraArgs,
		},
	}
}

func TestSupervisor_StartupReadinessAndRequest(t *testing.T) {
	requireStub(t)

	sup := NewSupervisor(makeStubSupervisorCfg(t), discardLogger(t))
	if err := sup.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = sup.Stop() })

	waitCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := sup.WaitReady(waitCtx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	endpoint := sup.Endpoint()
	if endpoint == "" {
		t.Fatal("Endpoint empty after WaitReady")
	}

	resp, err := http.Get(endpoint + "/health")
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("health status = %d", resp.StatusCode)
	}

	// Real chat-completions request through the supervised child.
	post, err := http.Post(endpoint+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"stub"}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	body, _ := io.ReadAll(post.Body)
	post.Body.Close()
	if !strings.Contains(string(body), "chatcmpl-stub") {
		t.Errorf("body = %s", body)
	}
}

func TestSupervisor_RestartsOnCrash(t *testing.T) {
	requireStub(t)

	sup := NewSupervisor(makeStubSupervisorCfg(t, "--exit-after-requests=1", "--exit-code=0"), discardLogger(t))
	if err := sup.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sup.Stop() })

	waitCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := sup.WaitReady(waitCtx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	// First request: succeeds; child then exits.
	if err := postOneCompletion(sup.Endpoint()); err != nil {
		t.Fatalf("first request: %v", err)
	}

	// Wait for the supervisor to recycle the child. After first restart
	// the supervisor's backoff is 2s (recordRestart count of 2 after
	// the prior success+exit, then sleep 2s before respawn) plus
	// readiness handshake. Give it ample headroom.
	if !waitForCondition(15*time.Second, func() bool {
		return sup.Endpoint() != "" && pingHealth(sup.Endpoint())
	}) {
		t.Fatalf("supervisor did not recycle child within timeout (perm_failed=%v)", sup.PermanentlyFailed())
	}

	// Second request lands on the new child.
	if err := postOneCompletion(sup.Endpoint()); err != nil {
		t.Fatalf("second request: %v", err)
	}
}

func TestSupervisor_PermanentFailAfterRestartStorm(t *testing.T) {
	requireStub(t)
	if testing.Short() {
		t.Skip("permanent-fail backoff sums to ~15s; skipping under -short")
	}

	// --exit-code=1 alone makes the stub exit immediately on every
	// spawn (see llamastub main.go). The supervisor should burn
	// maxRestarts attempts and flip permanent-fail.
	cfg := makeStubSupervisorCfg(t, "--exit-code=1")
	cfg.StartupTimeout = 500 * time.Millisecond // never going to ready
	sup := NewSupervisor(cfg, discardLogger(t))
	if err := sup.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sup.Stop() })

	// Total backoff for 6 attempts: 1+2+3+4+5 = 15s before the 6th try
	// records the over-limit. Add a healthy buffer for spawn time and
	// readiness probing.
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if sup.PermanentlyFailed() {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !sup.PermanentlyFailed() {
		t.Fatalf("supervisor did not enter permanent failure after restart storm")
	}
	if sup.Endpoint() != "" {
		t.Errorf("Endpoint() = %q after perm-fail; want empty", sup.Endpoint())
	}
}

func TestSupervisor_StartupTimeout(t *testing.T) {
	requireStub(t)

	cfg := makeStubSupervisorCfg(t, "--ready-after=10s")
	cfg.StartupTimeout = 500 * time.Millisecond
	sup := NewSupervisor(cfg, discardLogger(t))
	if err := sup.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sup.Stop() })

	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := sup.WaitReady(waitCtx)
	// The supervisor's probe ctx times out internally but the child is
	// still running (won't ever respond to /health within startup
	// budget). WaitReady returns ctx.Err once the outer deadline fires.
	if err == nil {
		t.Fatalf("WaitReady succeeded but stub is configured to never become ready")
	}
	if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "stopped") {
		t.Errorf("err = %v", err)
	}
}

func TestSupervisor_StopReapsChild(t *testing.T) {
	requireStub(t)

	sup := NewSupervisor(makeStubSupervisorCfg(t), discardLogger(t))
	if err := sup.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := sup.WaitReady(waitCtx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	if err := sup.Stop(); err != nil {
		t.Errorf("Stop: %v", err)
	}
	// done channel should be closed; supervisor goroutine drained.
	select {
	case <-sup.done:
	case <-time.After(2 * time.Second):
		t.Error("supervisor done channel not closed within 2s of Stop")
	}
	// Idempotent.
	if err := sup.Stop(); err != nil {
		t.Errorf("second Stop: %v", err)
	}
}

func TestSupervisor_StopDuringStream(t *testing.T) {
	requireStub(t)

	cfg := makeStubSupervisorCfg(t, "--slow-stream=200ms")
	sup := NewSupervisor(cfg, discardLogger(t))
	if err := sup.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sup.Stop() })

	waitCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := sup.WaitReady(waitCtx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	// Kick off a long stream; tear down the supervisor mid-stream.
	requestErr := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, _ := http.NewRequest(http.MethodPost, sup.Endpoint()+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			requestErr <- err
			return
		}
		defer resp.Body.Close()
		_, copyErr := io.Copy(io.Discard, resp.Body)
		requestErr <- copyErr
	}()

	time.Sleep(150 * time.Millisecond)
	stopStart := time.Now()
	if err := sup.Stop(); err != nil {
		t.Errorf("Stop: %v", err)
	}
	stopDuration := time.Since(stopStart)
	if stopDuration > 8*time.Second {
		t.Errorf("Stop took %v; expected <8s (SIGTERM grace + reap)", stopDuration)
	}
	wg.Wait()
	// Streaming request error/EOF is fine; we just want it to not hang.
	select {
	case <-requestErr:
	default:
	}
}

// TestBuildCmd_SingleSlot verifies the single-slot config preserves
// today's argv shape: -c == ContextWindow with no --parallel /
// --cont-batching flags. This is the no-multi-session path.
func TestBuildCmd_SingleSlot(t *testing.T) {
	s := &Supervisor{
		cfg: SupervisorConfig{
			BinaryPath: "/fake/llama-server",
			Host:       "127.0.0.1",
			Port:       8080,
			Model: config.LocalModelConfig{
				ID:            "m",
				ModelPath:     "/m.gguf",
				ContextWindow: 4096,
			},
			ParallelSlots: 1,
		},
		log:    discardLogger(t),
		runCtx: context.Background(),
	}
	args := s.buildCmd().Args[1:] // strip program name
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-c 4096") {
		t.Errorf("expected '-c 4096' in argv, got: %s", joined)
	}
	if strings.Contains(joined, "--parallel") {
		t.Errorf("did not expect --parallel for single-slot, got: %s", joined)
	}
	if strings.Contains(joined, "--cont-batching") {
		t.Errorf("did not expect --cont-batching for single-slot, got: %s", joined)
	}
}

// TestBuildCmd_MultiSlot verifies that ParallelSlots > 1 multiplies
// -c by the slot count and appends --parallel + --cont-batching.
func TestBuildCmd_MultiSlot(t *testing.T) {
	s := &Supervisor{
		cfg: SupervisorConfig{
			BinaryPath: "/fake/llama-server",
			Host:       "127.0.0.1",
			Port:       8080,
			Model: config.LocalModelConfig{
				ID:            "m",
				ModelPath:     "/m.gguf",
				ContextWindow: 32768,
			},
			ParallelSlots: 4,
		},
		log:    discardLogger(t),
		runCtx: context.Background(),
	}
	args := s.buildCmd().Args[1:]
	joined := strings.Join(args, " ")
	// 32768 * 4 = 131072
	if !strings.Contains(joined, "-c 131072") {
		t.Errorf("expected '-c 131072' in argv, got: %s", joined)
	}
	if !strings.Contains(joined, "--parallel 4") {
		t.Errorf("expected '--parallel 4' in argv, got: %s", joined)
	}
	if !strings.Contains(joined, "--cont-batching") {
		t.Errorf("expected '--cont-batching' in argv, got: %s", joined)
	}
}

// TestBuildCmd_ExtraArgsAppended verifies operator-supplied
// extra_args still land at the tail of the argv (the validation
// layer rejects --parallel / --cont-batching, so anything that
// reaches buildCmd is safe to forward verbatim).
func TestBuildCmd_ExtraArgsAppended(t *testing.T) {
	s := &Supervisor{
		cfg: SupervisorConfig{
			BinaryPath: "/fake/llama-server",
			Host:       "127.0.0.1",
			Port:       8080,
			Model: config.LocalModelConfig{
				ID:            "m",
				ModelPath:     "/m.gguf",
				ContextWindow: 4096,
				ExtraArgs:     []string{"--flash-attn", "--mlock"},
			},
			ParallelSlots: 1,
		},
		log:    discardLogger(t),
		runCtx: context.Background(),
	}
	args := s.buildCmd().Args[1:]
	if args[len(args)-2] != "--flash-attn" || args[len(args)-1] != "--mlock" {
		t.Errorf("expected extra_args at tail, got: %v", args)
	}
}

func TestPickEphemeralPort(t *testing.T) {
	port, err := pickEphemeralPort("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if port <= 0 || port > 65535 {
		t.Errorf("port = %d", port)
	}
}

// helpers

func postOneCompletion(endpoint string) error {
	resp, err := http.Post(endpoint+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"stub"}`))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 200 {
		return errors.New("non-200 from stub")
	}
	return nil
}

func pingHealth(endpoint string) bool {
	resp, err := http.Get(endpoint + "/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == 200
}

func waitForCondition(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}
