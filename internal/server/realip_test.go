/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRealClientIP(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		remoteAddr string
		headers    map[string]string
		want       string
	}{
		{
			name:       "remote_addr_only",
			remoteAddr: "192.0.2.10:443",
			want:       "192.0.2.10",
		},
		{
			name:       "ipv6_remote_addr_with_port",
			remoteAddr: "[2001:db8::1]:8080",
			want:       "2001:db8::1",
		},
		{
			name:       "cf_connecting_ip_wins",
			remoteAddr: "10.0.0.1:443",
			headers: map[string]string{
				"CF-Connecting-IP": "203.0.113.5",
				"X-Real-IP":        "198.51.100.7",
				"X-Forwarded-For":  "198.51.100.7, 10.0.0.1",
			},
			want: "203.0.113.5",
		},
		{
			name:       "x_real_ip_when_no_cf",
			remoteAddr: "10.0.0.1:443",
			headers: map[string]string{
				"X-Real-IP":       "198.51.100.7",
				"X-Forwarded-For": "1.2.3.4, 10.0.0.1",
			},
			want: "198.51.100.7",
		},
		{
			name:       "xff_rightmost_when_only_xff",
			remoteAddr: "10.0.0.1:443",
			headers: map[string]string{
				"X-Forwarded-For": "1.2.3.4, 5.6.7.8, 192.0.2.99",
			},
			want: "192.0.2.99",
		},
		{
			name:       "xff_with_spaces",
			remoteAddr: "10.0.0.1:443",
			headers: map[string]string{
				"X-Forwarded-For": " 1.2.3.4 , 192.0.2.55 ",
			},
			want: "192.0.2.55",
		},
		{
			name:       "xff_skips_empty_entries",
			remoteAddr: "10.0.0.1:443",
			headers: map[string]string{
				"X-Forwarded-For": "1.2.3.4, ",
			},
			want: "1.2.3.4",
		},
		{
			name:       "cf_with_garbage_falls_through",
			remoteAddr: "10.0.0.1:443",
			headers: map[string]string{
				"CF-Connecting-IP": "not-an-ip",
				"X-Real-IP":        "198.51.100.7",
			},
			want: "198.51.100.7",
		},
		{
			name:       "all_garbage_returns_empty",
			remoteAddr: "garbage",
			headers: map[string]string{
				"X-Real-IP": "also-garbage",
			},
			want: "",
		},
		{
			name:       "ipv6_in_xff",
			remoteAddr: "10.0.0.1:443",
			headers: map[string]string{
				"X-Forwarded-For": "2001:db8::abcd",
			},
			want: "2001:db8::abcd",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tc.remoteAddr
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			if got := realClientIP(r); got != tc.want {
				t.Errorf("realClientIP() = %q; want %q", got, tc.want)
			}
		})
	}
}
