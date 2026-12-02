/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

// NetworkConfig is the per-network NFD API + algod endpoint set used by the
// nfd-cli SDK. The node only consumes APIURL — algod is reused from the
// node's existing client built in main.go via buildEscrowWiring — but the
// full struct shape is preserved for parity with the upstream SDK.
type NetworkConfig struct {
	APIURL     string
	AlgodURL   string
	AlgodToken string
}

var (
	MainNetConfig = NetworkConfig{
		APIURL:     "https://api.nf.domains",
		AlgodURL:   "https://mainnet-api.4160.nodely.dev",
		AlgodToken: "",
	}

	TestNetConfig = NetworkConfig{
		APIURL:     "https://api.testnet.nf.domains",
		AlgodURL:   "https://testnet-api.4160.nodely.dev",
		AlgodToken: "",
	}

	BetaNetConfig = NetworkConfig{
		APIURL:     "https://api.betanet.nf.domains",
		AlgodURL:   "https://betanet-api.4160.nodely.dev",
		AlgodToken: "",
	}
)

// ConfigForNetwork picks the public NFD endpoint set for the given
// network name. "localnet" (and any other unknown value) falls through
// to MainNetConfig so the service is still constructible — callers
// running on localnet are expected to supply an explicit APIURL
// override pointing at whichever public NFD endpoint they want to
// talk to.
func ConfigForNetwork(network string) NetworkConfig {
	switch network {
	case "mainnet", "":
		return MainNetConfig
	case "testnet":
		return TestNetConfig
	case "betanet":
		return BetaNetConfig
	default:
		return MainNetConfig
	}
}
