/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

// resolveRetention returns the retention tier advertised for one model. It is a
// thin delegate to config.Config.RetentionForModel, which is the single
// resolver: the same value feeds the policy fingerprint, and a node that hashed
// one posture while advertising another would be worse than one that advertised
// none. Kept as a method here so the advertising path reads like its neighbours
// (resolveModelSource, resolveRetention) rather than reaching into s.cfg inline.
func (s *Server) resolveRetention(id string) string {
	return s.cfg.RetentionForModel(id)
}
