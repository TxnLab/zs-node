/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tls

import (
	"context"
	"log/slog"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// zapToSlog returns a *zap.Logger whose entries are forwarded to the
// supplied slog.Logger. CertMagic hard-codes a *zap.Logger on its
// Config / ACMEIssuer / Cache; routing it back through slog keeps the
// node's log format uniform (otherwise CertMagic emits zap-style
// float-second timestamps with structured "error" fields that look
// alarming on first-run paths like "no saved ACME account yet").
func zapToSlog(log *slog.Logger) *zap.Logger {
	return zap.New(&slogCore{log: log})
}

// slogCore is a zapcore.Core that flattens each entry into a
// slog.Record. Field translation goes through zap's MapObjectEncoder
// so we don't have to replicate every FieldType case by hand — the
// encoder already understands all of zap's primitive, error, time,
// duration, array, and reflected types.
type slogCore struct {
	log    *slog.Logger
	fields []zapcore.Field
}

func (c *slogCore) Enabled(lvl zapcore.Level) bool {
	return c.log.Enabled(context.Background(), zapToSlogLevel(lvl))
}

func (c *slogCore) With(fs []zapcore.Field) zapcore.Core {
	nf := make([]zapcore.Field, 0, len(c.fields)+len(fs))
	nf = append(nf, c.fields...)
	nf = append(nf, fs...)
	return &slogCore{log: c.log, fields: nf}
}

func (c *slogCore) Check(ent zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if c.Enabled(ent.Level) {
		return ce.AddCore(ent, c)
	}
	return ce
}

func (c *slogCore) Write(ent zapcore.Entry, fs []zapcore.Field) error {
	lvl := zapToSlogLevel(ent.Level)
	if !c.log.Enabled(context.Background(), lvl) {
		return nil
	}
	rec := slog.NewRecord(ent.Time, lvl, ent.Message, 0)
	enc := zapcore.NewMapObjectEncoder()
	for _, f := range c.fields {
		f.AddTo(enc)
	}
	for _, f := range fs {
		f.AddTo(enc)
	}
	for k, v := range enc.Fields {
		rec.AddAttrs(slog.Any(k, v))
	}
	if ent.LoggerName != "" {
		rec.AddAttrs(slog.String("logger", ent.LoggerName))
	}
	return c.log.Handler().Handle(context.Background(), rec)
}

func (c *slogCore) Sync() error { return nil }

func zapToSlogLevel(l zapcore.Level) slog.Level {
	switch l {
	case zapcore.DebugLevel:
		return slog.LevelDebug
	case zapcore.InfoLevel:
		return slog.LevelInfo
	case zapcore.WarnLevel:
		return slog.LevelWarn
	case zapcore.ErrorLevel, zapcore.DPanicLevel, zapcore.PanicLevel, zapcore.FatalLevel:
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
