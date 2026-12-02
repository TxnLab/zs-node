/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/tls/dns"
)

func writeSelfSignedPair(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	certOut, err := os.Create(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	certOut.Close()

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}); err != nil {
		t.Fatal(err)
	}
	keyOut.Close()
	return certPath, keyPath
}

func silentLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestBuildServerTLSConfig_DisabledReturnsNil(t *testing.T) {
	for _, mode := range []string{"", config.TLSModeOff} {
		cfg := config.TLSConfig{Mode: mode}
		tlsCfg, cleanup, err := BuildServerTLSConfig(context.Background(), cfg, dns.Deps{}, silentLogger())
		if err != nil {
			t.Fatalf("mode=%q: BuildServerTLSConfig: %v", mode, err)
		}
		if tlsCfg != nil {
			t.Errorf("mode=%q: tlsCfg should be nil when TLS disabled", mode)
		}
		if cleanup != nil {
			t.Errorf("mode=%q: cleanup should be nil when TLS disabled", mode)
		}
	}
}

func TestBuildServerTLSConfig_ManualLoadsCert(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeSelfSignedPair(t, dir)

	cfg := config.TLSConfig{
		Mode:   config.TLSModeManual,
		Manual: config.ManualTLS{CertPath: certPath, KeyPath: keyPath},
	}
	tlsCfg, cleanup, err := BuildServerTLSConfig(context.Background(), cfg, dns.Deps{}, silentLogger())
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}
	if cleanup != nil {
		t.Error("manual mode should not return a cleanup func")
	}
	if tlsCfg == nil {
		t.Fatal("tlsCfg is nil")
	}
	if got, want := len(tlsCfg.Certificates), 1; got != want {
		t.Errorf("certificates len = %d, want %d", got, want)
	}
	if tlsCfg.MinVersion != 0x0303 { // tls.VersionTLS12
		t.Errorf("MinVersion = 0x%x, want 0x0303 (TLS12)", tlsCfg.MinVersion)
	}
	wantProtos := map[string]bool{"h2": true, "http/1.1": true}
	for p := range wantProtos {
		found := false
		for _, np := range tlsCfg.NextProtos {
			if np == p {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("NextProtos missing %q (got %v)", p, tlsCfg.NextProtos)
		}
	}
}

func TestBuildServerTLSConfig_ManualMissingCertReturnsError(t *testing.T) {
	cfg := config.TLSConfig{
		Mode: config.TLSModeManual,
		Manual: config.ManualTLS{
			CertPath: "/does/not/exist.crt",
			KeyPath:  "/does/not/exist.key",
		},
	}
	_, _, err := BuildServerTLSConfig(context.Background(), cfg, dns.Deps{}, silentLogger())
	if err == nil {
		t.Fatal("expected error for missing cert file")
	}
	if !strings.Contains(err.Error(), "load cert/key") {
		t.Errorf("error should mention load cert/key, got: %v", err)
	}
}

func TestBuildServerTLSConfig_ManualMismatchedKeyReturnsError(t *testing.T) {
	dir := t.TempDir()
	cert1, _ := writeSelfSignedPair(t, dir)
	dir2 := t.TempDir()
	_, key2 := writeSelfSignedPair(t, dir2)

	cfg := config.TLSConfig{
		Mode: config.TLSModeManual,
		Manual: config.ManualTLS{
			CertPath: cert1,
			KeyPath:  key2,
		},
	}
	_, _, err := BuildServerTLSConfig(context.Background(), cfg, dns.Deps{}, silentLogger())
	if err == nil {
		t.Fatal("expected error when cert and key are unrelated")
	}
}
