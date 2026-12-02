/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
)

// Supervisor owns one `llama-server` child process: it spawns it,
// blocks startup on a /health 200 handshake, pipes stderr into slog,
// restarts the child on unexpected exit (bounded), and tears it down
// on Stop. Concurrent requests during a restart see Endpoint() == ""
// and should surface a model_unavailable error to the caller.
//
// Lifecycle:
//
//	sup := NewSupervisor(cfg, log)
//	sup.Start(ctx)              // returns immediately; child boots in background
//	sup.WaitReady(ctx)          // blocks until first /health 200 or perm-fail
//	sup.Endpoint()              // "http://host:port"; "" before ready / after perm-fail
//	sup.Stop()                  // SIGTERM, ~5s grace, SIGKILL; idempotent
//
// Restart policy: up to maxRestarts attempts within restartWindow.
// Hitting the rate limit transitions to permanently_failed; the
// supervisor stops respawning and Endpoint() returns "" thereafter.
// These knobs are intentionally not config-surfaced — tune
// them here based on production data, not operator YAML.
const (
	maxRestarts    = 5
	restartWindow  = 60 * time.Second
	healthInterval = 200 * time.Millisecond
	stopGrace      = 5 * time.Second
)

// SupervisorConfig is the construction-time view passed by the
// LocalLlamaProvider. All fields come from config.LocalLLMConfig +
// the chosen model entry.
//
// ParallelSlots is the resolved (post-default) slot count: the
// LocalLlamaProvider must substitute Hayai.MaxActiveTickets when the
// operator left LocalLLMConfig.ParallelSlots zero, so by the time the
// supervisor sees it, the value is concrete (>= 1). The supervisor
// passes -c (Model.ContextWindow * ParallelSlots) and, when slots > 1,
// appends --parallel <N> --cont-batching to the llama-server command.
type SupervisorConfig struct {
	BinaryPath     string
	Model          config.LocalModelConfig
	Host           string
	Port           int // 0 = supervisor picks an ephemeral port
	StartupTimeout time.Duration
	ParallelSlots  int
	VerboseLlama   bool // also pump stdout into slog (off by default)
}

// Supervisor is safe for concurrent use; the embedded mutex guards
// the cmd / endpoint / permFailed / restartTimes fields. WaitReady
// readers see ready closed by superviseLoop's first-readiness write.
type Supervisor struct {
	cfg SupervisorConfig
	log *slog.Logger

	runCtx    context.Context
	runCancel context.CancelFunc

	startOnce sync.Once
	stopOnce  sync.Once

	mu           sync.RWMutex
	cmd          *exec.Cmd
	endpoint     string
	permFailed   bool
	restartTimes []time.Time

	ready chan struct{} // closed on first /health 200
	done  chan struct{} // closed once superviseLoop exits

	// healthClient is broken out so tests can swap in a fake; real
	// usage keeps the default loopback client. Timeout is short — we
	// poll repeatedly during startup, so a 1s per-probe deadline keeps
	// total wall time tracking startup_timeout.
	healthClient *http.Client
}

// NewSupervisor constructs but does not start a Supervisor.
func NewSupervisor(cfg SupervisorConfig, log *slog.Logger) *Supervisor {
	if log == nil {
		log = slog.Default()
	}
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.StartupTimeout <= 0 {
		cfg.StartupTimeout = 60 * time.Second
	}
	if cfg.ParallelSlots < 1 {
		cfg.ParallelSlots = 1
	}
	return &Supervisor{
		cfg:   cfg,
		log:   log.With(slog.String("component", "llama-supervisor"), slog.String("model_id", cfg.Model.ID)),
		ready: make(chan struct{}),
		done:  make(chan struct{}),
		healthClient: &http.Client{
			Timeout: time.Second,
		},
	}
}

// Start spawns the child in the background and returns immediately.
// Subsequent Start calls are no-ops. Use WaitReady to block until the
// child is serving traffic.
//
// The provided ctx scopes only the initial port pick; the supervisor
// itself runs under a private context that survives until Stop().
func (s *Supervisor) Start(ctx context.Context) error {
	var startErr error
	s.startOnce.Do(func() {
		port := s.cfg.Port
		if port == 0 {
			p, err := pickEphemeralPort(s.cfg.Host)
			if err != nil {
				startErr = fmt.Errorf("pick port: %w", err)
				return
			}
			port = p
		}
		s.cfg.Port = port

		s.mu.Lock()
		s.endpoint = "" // not ready yet — populated by superviseLoop on first /health 200
		s.mu.Unlock()

		s.runCtx, s.runCancel = context.WithCancel(context.Background())
		go s.superviseLoop()
		s.log.Info("supervisor started",
			slog.String("binary_path", s.cfg.BinaryPath),
			slog.String("model_path", s.cfg.Model.ModelPath),
			slog.String("host", s.cfg.Host),
			slog.Int("port", s.cfg.Port),
			slog.Duration("startup_timeout", s.cfg.StartupTimeout),
		)
	})
	return startErr
}

// WaitReady blocks until the supervisor's first /health 200, the
// supervisor enters permanent failure, or ctx is done.
func (s *Supervisor) WaitReady(ctx context.Context) error {
	select {
	case <-s.ready:
		return nil
	case <-s.runCtx.Done():
		return errors.New("supervisor stopped before ready")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Endpoint returns the loopback URL the LocalLlamaProvider should
// post to, or "" when the child is not currently serving traffic.
func (s *Supervisor) Endpoint() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.permFailed {
		return ""
	}
	return s.endpoint
}

// PermanentlyFailed reports whether the supervisor has given up
// restarting the child. Used by the provider to surface
// model_unavailable on subsequent requests.
func (s *Supervisor) PermanentlyFailed() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.permFailed
}

// Stop cancels the supervisor context (which sends SIGTERM to the
// child via exec.CommandContext + cmd.Cancel) and waits up to
// stopGrace+1s for the supervise loop to drain. Idempotent.
func (s *Supervisor) Stop() error {
	s.stopOnce.Do(func() {
		if s.runCancel != nil {
			s.runCancel()
		}
		if s.done != nil {
			select {
			case <-s.done:
			case <-time.After(stopGrace + time.Second):
				s.log.Warn("supervisor stop timed out waiting for run loop")
			}
		}
	})
	return nil
}

// superviseLoop is the spawn-watch-restart loop. Exits when runCtx is
// cancelled or maxRestarts within restartWindow is exceeded.
func (s *Supervisor) superviseLoop() {
	defer close(s.done)

	for {
		if err := s.runCtx.Err(); err != nil {
			return
		}

		cmd := s.buildCmd()
		stderr, err := cmd.StderrPipe()
		if err != nil {
			s.log.Error("stderr pipe failed", slog.Any("err", err))
			s.markPermFailed("stderr pipe: " + err.Error())
			return
		}
		var stdout io.ReadCloser
		if s.cfg.VerboseLlama {
			stdout, err = cmd.StdoutPipe()
			if err != nil {
				s.log.Error("stdout pipe failed", slog.Any("err", err))
				s.markPermFailed("stdout pipe: " + err.Error())
				return
			}
		}

		if err := cmd.Start(); err != nil {
			s.log.Error("llama-server failed to start", slog.Any("err", err))
			if !s.recordRestart() {
				s.markPermFailed("start failed: " + err.Error())
				return
			}
			s.backoff()
			continue
		}

		s.mu.Lock()
		s.cmd = cmd
		s.mu.Unlock()
		s.log.Info("llama-server spawned", slog.Int("pid", cmd.Process.Pid))

		// Pump child logs into slog. These goroutines exit when the pipe
		// closes (i.e. when the child dies or is reaped).
		var pumpsWG sync.WaitGroup
		pumpsWG.Add(1)
		go func() {
			defer pumpsWG.Done()
			pumpLog(stderr, slog.LevelWarn, s.log)
		}()
		if stdout != nil {
			pumpsWG.Add(1)
			go func() {
				defer pumpsWG.Done()
				pumpLog(stdout, slog.LevelInfo, s.log)
			}()
		}

		// Health-probe goroutine: signals readiness to WaitReady on the
		// first 200, gives up at startup_timeout. We don't kill the
		// child on health timeout — the cmd.Wait() below will surface
		// the death naturally if llama-server is hung.
		probeCtx, probeCancel := context.WithTimeout(s.runCtx, s.cfg.StartupTimeout)
		go s.probeReady(probeCtx)

		waitErr := cmd.Wait()
		probeCancel()
		pumpsWG.Wait()

		s.mu.Lock()
		s.cmd = nil
		// On unexpected exit, the previous endpoint is no longer
		// valid until the next child binds. Clear it so concurrent
		// requests fail fast rather than dialing a dead port.
		wasReady := s.endpoint != ""
		s.endpoint = ""
		s.mu.Unlock()

		if s.runCtx.Err() != nil {
			// Clean shutdown — Stop() cancelled us.
			return
		}

		if waitErr != nil {
			s.log.Warn("llama-server exited", slog.Any("err", waitErr), slog.Bool("was_ready", wasReady))
		} else {
			s.log.Warn("llama-server exited cleanly", slog.Bool("was_ready", wasReady))
		}

		if !s.recordRestart() {
			s.markPermFailed(fmt.Sprintf("exceeded %d restarts in %s", maxRestarts, restartWindow))
			return
		}
		s.backoff()
	}
}

// buildCmd assembles the exec.Cmd for one llama-server spawn.
// Cancel + WaitDelay together implement SIGTERM-then-SIGKILL when
// the supervisor's runCtx is cancelled.
//
// Concurrency: llama-server divides its KV cache (-c) evenly across
// `--parallel N` slots, so per-session usable context is `c / N`. To
// keep Model.ContextWindow's per-session meaning under multi-slot
// configs, the supervisor multiplies it by ParallelSlots before
// passing -c. --cont-batching is added whenever ParallelSlots > 1
// (the only sane setting for concurrent decoding); a single-slot
// config preserves today's args verbatim.
func (s *Supervisor) buildCmd() *exec.Cmd {
	ctxPerSlot := s.cfg.Model.ContextWindow
	totalCtx := ctxPerSlot * uint64(s.cfg.ParallelSlots)
	args := []string{
		"--host", s.cfg.Host,
		"--port", strconv.Itoa(s.cfg.Port),
		"--model", s.cfg.Model.ModelPath,
		"-c", strconv.FormatUint(totalCtx, 10),
	}
	if s.cfg.ParallelSlots > 1 {
		args = append(args,
			"--parallel", strconv.Itoa(s.cfg.ParallelSlots),
			"--cont-batching",
		)
	}
	if s.cfg.Model.GPULayers > 0 {
		args = append(args, "-ngl", strconv.Itoa(s.cfg.Model.GPULayers))
	}
	if s.cfg.Model.Threads > 0 {
		args = append(args, "-t", strconv.Itoa(s.cfg.Model.Threads))
	}
	args = append(args, s.cfg.Model.ExtraArgs...)

	s.log.Info("llama-server slot config",
		slog.Int("parallel_slots", s.cfg.ParallelSlots),
		slog.Uint64("ctx_per_session", ctxPerSlot),
		slog.Uint64("total_kv_ctx", totalCtx),
		slog.Bool("cont_batching", s.cfg.ParallelSlots > 1))

	cmd := exec.CommandContext(s.runCtx, s.cfg.BinaryPath, args...)
	cmd.Cancel = func() error {
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	cmd.WaitDelay = stopGrace
	return cmd
}

// probeReady polls /health every healthInterval until 200 or ctx
// done. On success it records the endpoint and closes ready (once).
// On context done it returns silently — the cmd.Wait() observer will
// see the child die and recycle.
func (s *Supervisor) probeReady(ctx context.Context) {
	url := "http://" + net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port)) + "/health"
	t := time.NewTicker(healthInterval)
	defer t.Stop()

	// First probe is immediate so a fast-loading model doesn't pay the
	// healthInterval tax.
	if s.checkHealth(ctx, url) {
		s.markReady()
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if s.checkHealth(ctx, url) {
				s.markReady()
				return
			}
		}
	}
}

func (s *Supervisor) checkHealth(ctx context.Context, url string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	resp, err := s.healthClient.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// markReady records the now-live endpoint and closes ready exactly
// once. Subsequent restarts re-populate endpoint but ready stays
// closed (consumers are signaled "the supervisor reached ready
// state at least once" — request-time error handling owns liveness).
func (s *Supervisor) markReady() {
	endpoint := "http://" + net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	s.mu.Lock()
	s.endpoint = endpoint
	s.mu.Unlock()
	select {
	case <-s.ready:
		// already closed (subsequent ready after a restart)
	default:
		close(s.ready)
		s.log.Info("llama-server ready", slog.String("endpoint", endpoint))
	}
}

// recordRestart trims the restart ring to the active window and
// returns true when another attempt is allowed, false when the rate
// limit has been exceeded.
func (s *Supervisor) recordRestart() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-restartWindow)
	pruned := s.restartTimes[:0]
	for _, t := range s.restartTimes {
		if t.After(cutoff) {
			pruned = append(pruned, t)
		}
	}
	pruned = append(pruned, now)
	s.restartTimes = pruned
	return len(s.restartTimes) <= maxRestarts
}

func (s *Supervisor) markPermFailed(reason string) {
	s.mu.Lock()
	s.permFailed = true
	s.endpoint = ""
	s.mu.Unlock()
	s.log.Error("llama-server permanently failed; subsequent requests will return model_unavailable",
		slog.String("reason", reason))
}

// backoff sleeps before the next restart attempt. Linear backoff
// keyed on recent restart count: more recent failures = longer sleep.
// Bounded so a burst of crashes don't pin the supervisor for hours.
func (s *Supervisor) backoff() {
	s.mu.RLock()
	n := len(s.restartTimes)
	s.mu.RUnlock()
	d := time.Duration(n) * time.Second
	if d > 16*time.Second {
		d = 16 * time.Second
	}
	select {
	case <-s.runCtx.Done():
	case <-time.After(d):
	}
}

// pickEphemeralPort opens a TCP listener on host:0, captures the
// OS-assigned port, and closes the listener. There is a brief race
// between Close and llama-server binding the same port; in single-
// tenant supervisor usage this is acceptable and EADDRINUSE would
// just count as a failed start (handled by the restart loop).
func pickEphemeralPort(host string) (int, error) {
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return 0, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

// pumpLog drains a child stdio pipe into slog one line at a time.
// Uses ReadString rather than bufio.Scanner so a pathologically long
// log line (rare but llama-server can spew long warmup messages)
// doesn't get silently dropped at the 64KB Scanner cap.
func pumpLog(r io.Reader, level slog.Level, log *slog.Logger) {
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			log.Log(context.Background(), level, strings.TrimRight(line, "\r\n"))
		}
		if err != nil {
			return
		}
	}
}
