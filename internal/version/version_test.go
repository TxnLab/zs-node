/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package version

import (
	"runtime/debug"
	"testing"
)

func TestInfoFromSettings(t *testing.T) {
	tests := []struct {
		name     string
		settings []debug.BuildSetting
		want     Info
	}{
		{
			name: "full metadata truncates the revision to a short commit",
			settings: []debug.BuildSetting{
				{Key: "vcs", Value: "git"},
				{Key: "vcs.revision", Value: "5f344de877c0a803032227bd7a9fd9676639be69"},
				{Key: "vcs.time", Value: "2026-09-03T06:05:20Z"},
				{Key: "vcs.modified", Value: "false"},
			},
			want: Info{Commit: "5f344de", CommitTime: "2026-09-03T06:05:20Z"},
		},
		{
			// A revision shorter than the 7 chars we trim to is taken whole
			// rather than sliced out of range.
			name:     "short revision is kept verbatim",
			settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}},
			want:     Info{Commit: "abc"},
		},
		{
			name: "modified stamps dirty",
			settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "5f344de877c0a803"},
				{Key: "vcs.modified", Value: "true"},
			},
			want: Info{Commit: "5f344de", Dirty: true},
		},
		{
			// `go build -buildvcs=false`, or a build outside a checkout.
			name:     "no vcs settings",
			settings: []debug.BuildSetting{{Key: "-trimpath", Value: "true"}},
			want:     Info{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := infoFromSettings(tc.settings); got != tc.want {
				t.Errorf("infoFromSettings() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestInfoSummary(t *testing.T) {
	tests := []struct {
		name string
		info Info
		want string
	}{
		{
			name: "clean",
			info: Info{Commit: "5f344de", CommitTime: "2026-09-03T06:05:20Z"},
			want: "5f344de [2026-09-03T06:05:20Z]",
		},
		{
			name: "dirty",
			info: Info{Commit: "5f344de", CommitTime: "2026-09-03T06:05:20Z", Dirty: true},
			want: "5f344de-dirty [2026-09-03T06:05:20Z]",
		},
		{
			// Never empty: /v1/zs/details must stay self-describing.
			name: "nothing recorded",
			want: "unknown [unknown]",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.info.Summary(); got != tc.want {
				t.Errorf("Info%+v.Summary() = %q, want %q", tc.info, got, tc.want)
			}
		})
	}
}
