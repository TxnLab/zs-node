/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tls

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestZapToSlog_ForwardsMessageAndFields(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	z := zapToSlog(log)
	z.Info("hello",
		zap.String("k", "v"),
		zap.Int("n", 42),
		zap.Error(errors.New("boom")),
	)

	out := buf.String()
	for _, want := range []string{
		`level=INFO`,
		`msg=hello`,
		`k=v`,
		`n=42`,
		`error=boom`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in output, got: %s", want, out)
		}
	}
}

func TestZapToSlog_LevelMapping(t *testing.T) {
	cases := []struct {
		emit func(*zap.Logger)
		want string
	}{
		{func(l *zap.Logger) { l.Debug("d") }, `level=DEBUG`},
		{func(l *zap.Logger) { l.Info("i") }, `level=INFO`},
		{func(l *zap.Logger) { l.Warn("w") }, `level=WARN`},
		{func(l *zap.Logger) { l.Error("e") }, `level=ERROR`},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		z := zapToSlog(log)
		tc.emit(z)
		if !strings.Contains(buf.String(), tc.want) {
			t.Errorf("expected %q in output, got: %s", tc.want, buf.String())
		}
	}
}

func TestZapToSlog_WithChainedFields(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	z := zapToSlog(log).With(zap.String("component", "certmagic"))
	z.Info("hello", zap.String("k", "v"))
	out := buf.String()
	if !strings.Contains(out, `component=certmagic`) || !strings.Contains(out, `k=v`) {
		t.Errorf("expected chained + per-call fields, got: %s", out)
	}
}
