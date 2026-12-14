/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"crypto/x509"
	"sync"
)

// NVIDIA's two attestation roots, as NVIDIA's attestation SDK embeds them
// (NVIDIA/attestation-sdk nv-attestation-sdk-cpp/src/internal/certs.h,
// DEVICE_ROOT_CERT and RIM_ROOT_CERT) and docs.ndis.nvidia.com publishes them.
// TestNVIDIAPinnedRoots pins their fingerprints.
//
// The device root anchors every Hopper and Blackwell GPU's identity chain and
// is valid to 9999. The RIM root anchors the signed reference values for GPU
// drivers and VBIOS, valid to 2053; NDIS labels it for networking cards, but it
// is the root NVIDIA's own verifier checks GPU RIMs against. NVIDIA also
// publishes a second device root ("L1B") and a CoRIM root (CA001) that its SDK
// uses only for Rubin's CoRIM path: neither signs anything a Hopper or
// Blackwell GPU sends, so neither is trusted here.
const (
	nvidiaDeviceRootPEM = `-----BEGIN CERTIFICATE-----
MIICCzCCAZCgAwIBAgIQLTZwscoQBBHB/sDoKgZbVDAKBggqhkjOPQQDAzA1MSIw
IAYDVQQDDBlOVklESUEgRGV2aWNlIElkZW50aXR5IENBMQ8wDQYDVQQKDAZOVklE
SUEwIBcNMjExMTA1MDAwMDAwWhgPOTk5OTEyMzEyMzU5NTlaMDUxIjAgBgNVBAMM
GU5WSURJQSBEZXZpY2UgSWRlbnRpdHkgQ0ExDzANBgNVBAoMBk5WSURJQTB2MBAG
ByqGSM49AgEGBSuBBAAiA2IABA5MFKM7+KViZljbQSlgfky/RRnEQScW9NDZF8SX
gAW96r6u/Ve8ZggtcYpPi2BS4VFu6KfEIrhN6FcHG7WP05W+oM+hxj7nyA1r1jkB
2Ry70YfThX3Ba1zOryOP+MJ9vaNjMGEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8B
Af8EBAMCAQYwHQYDVR0OBBYEFFeF/4PyY8xlfWi3Olv0jUrL+0lfMB8GA1UdIwQY
MBaAFFeF/4PyY8xlfWi3Olv0jUrL+0lfMAoGCCqGSM49BAMDA2kAMGYCMQCPeFM3
TASsKQVaT+8S0sO9u97PVGCpE9d/I42IT7k3UUOLSR/qvJynVOD1vQKVXf0CMQC+
EY55WYoDBvs2wPAH1Gw4LbcwUN8QCff8bFmV4ZxjCRr4WXTLFHBKjbfneGSBWwA=
-----END CERTIFICATE-----`

	nvidiaRIMRootPEM = `-----BEGIN CERTIFICATE-----
MIICKTCCAbCgAwIBAgIQRdrjoA5QN73fh1N17LXicDAKBggqhkjOPQQDAzBFMQsw
CQYDVQQGEwJVUzEPMA0GA1UECgwGTlZJRElBMSUwIwYDVQQDDBxOVklESUEgQ29S
SU0gc2lnbmluZyBSb290IENBMCAXDTIzMDMxNjE1MzczNFoYDzIwNTMwMzA4MTUz
NzM0WjBFMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGTlZJRElBMSUwIwYDVQQDDBxO
VklESUEgQ29SSU0gc2lnbmluZyBSb290IENBMHYwEAYHKoZIzj0CAQYFK4EEACID
YgAEuECyi9vNM+Iw2lfUzyBldHAwaC1HF7TCgp12QcEyUTm3Tagxwr48d55+K2VI
lWYIDk7NlAIQdcV/Ff7euGLI+Qauj93HsSI4WX298PpW54RTgz9tC+Q684caR/BX
WEeZo2MwYTAdBgNVHQ4EFgQUpaXrOPK4ZDAk08DBskn594zeZjAwHwYDVR0jBBgw
FoAUpaXrOPK4ZDAk08DBskn594zeZjAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8B
Af8EBAMCAQYwCgYIKoZIzj0EAwMDZwAwZAIwHGDyscDP6ihHqRvZlI3eqZ4YkvjE
1duaN84tAHRVgxVMvNrp5Tnom3idHYGW/dskAjATvjIx6VzHm/4e2GiZAyZEIUBD
OKPzp5ei/A0iUZpdvngenDwV8Qa/wGdiTmJ7Bp4=
-----END CERTIFICATE-----`
)

// pinnedNVIDIARoots parses the two roots once. Each is checked to be
// self-signed here, so a mistyped literal panics on the first GPU appraisal
// rather than anchoring nothing; TestNVIDIAPinnedRoots keeps that out of a
// tested build.
var pinnedNVIDIARoots = sync.OnceValues(func() (device, rim *x509.Certificate) {
	var err error
	if device, err = parsePEMCert(nvidiaDeviceRootPEM); err != nil {
		panic("upstreamattest: pinned NVIDIA device root: " + err.Error())
	}
	if rim, err = parsePEMCert(nvidiaRIMRootPEM); err != nil {
		panic("upstreamattest: pinned NVIDIA RIM root: " + err.Error())
	}
	for _, c := range []*x509.Certificate{device, rim} {
		if err := c.CheckSignatureFrom(c); err != nil {
			panic("upstreamattest: pinned NVIDIA root " + c.Subject.CommonName + " is not self-signed: " + err.Error())
		}
	}
	return device, rim
})
