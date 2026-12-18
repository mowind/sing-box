package clashapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/stretchr/testify/require"
)

func TestLogRingAndIncrementalEndpoint(t *testing.T) {
	ring := newLogRing(3)
	ring.Push(log.Entry{Level: log.LevelInfo, Message: "first"})
	ring.Push(log.Entry{Level: log.LevelDebug, Message: "second-debug"})
	ring.Push(log.Entry{Level: log.LevelWarn, Message: "third"})

	// Incremental fetch from after=0 filtering level<=info omits debug.
	lines, next, truncated := ring.After(0, log.LevelInfo, 10)
	require.False(t, truncated)
	require.Equal(t, uint64(3), next)
	require.Len(t, lines, 2)
	require.Equal(t, uint64(1), lines[0].Seq)
	require.Equal(t, "first", lines[0].Payload)
	require.Equal(t, uint64(3), lines[1].Seq)
	require.Equal(t, "third", lines[1].Payload)

	// Push 3 more to evict entries 1..3 (ring capacity = 3).
	ring.Push(log.Entry{Level: log.LevelInfo, Message: "fourth"})
	ring.Push(log.Entry{Level: log.LevelInfo, Message: "fifth"})
	ring.Push(log.Entry{Level: log.LevelInfo, Message: "sixth"})

	// Polling from after=1 detects truncation because seq 2..3 were evicted.
	lines, next, truncated = ring.After(1, log.LevelInfo, 10)
	require.True(t, truncated)
	require.Equal(t, uint64(6), next)
	require.Len(t, lines, 3)
	require.Equal(t, "fourth", lines[0].Payload)

	// HTTP GET /logs?after=4&level=info returns only seq 5 and 6 without blocking.
	srv := &Server{logRing: ring}
	handler := getLogs(srv, nil)

	req := httptest.NewRequest(http.MethodGet, "/logs?after=4&level=info", nil)
	rec := httptest.NewRecorder()
	handler(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var body struct {
		Lines     []RingLogEntry `json:"lines"`
		Next      uint64         `json:"next"`
		Truncated bool           `json:"truncated"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.False(t, body.Truncated)
	require.Equal(t, uint64(6), body.Next)
	require.Len(t, body.Lines, 2)
	require.Equal(t, "fifth", body.Lines[0].Payload)
	require.Equal(t, "sixth", body.Lines[1].Payload)

	// Invalid after parameter returns 400.
	req = httptest.NewRequest(http.MethodGet, "/logs?after=notanumber", nil)
	rec = httptest.NewRecorder()
	handler(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestRedactSensitive(t *testing.T) {
	in := "connect tsubasa://my-pass-123@203.0.113.9:443 psk=abcd1234 local=10.9.0.2 loopback=127.0.0.1 Authorization: Bearer tok_xyz v6=2001:db8::5"
	redacted := redactSensitive(in, true)
	require.NotContains(t, redacted, "my-pass-123")
	require.NotContains(t, redacted, "203.0.113.9")
	require.NotContains(t, redacted, "abcd1234")
	require.NotContains(t, redacted, "tok_xyz")
	require.NotContains(t, redacted, "2001:db8::5")
	require.Contains(t, redacted, "10.9.0.2")
	require.Contains(t, redacted, "127.0.0.1")

	unredactedIPs := redactSensitive(in, false)
	require.NotContains(t, unredactedIPs, "my-pass-123")
	require.Contains(t, unredactedIPs, "203.0.113.9")
}

func TestGetDiagEndpoint(t *testing.T) {
	ring := newLogRing(16)
	ring.Push(log.Entry{Level: log.LevelInfo, Message: "dial 198.51.100.2:443 with psk=supersecret"})
	ring.Push(log.Entry{Level: log.LevelWarn, Message: "tun 10.9.0.2 ready"})

	tsProxy := &fakeTsubasaClashProxy{
		fakeClashOutbound: fakeClashOutbound{typ: "tsubasa-client", tag: "ts"},
		status: map[string]any{
			"ready":    true,
			"server":   "198.51.100.2:443",
			"password": "leak",
			"rtt_ms":   21,
		},
	}

	srv := &Server{
		startedAt: time.Now().Add(-5 * time.Second),
		logRing:   ring,
		outbound: &fakeClashOutboundManager{
			outbounds: map[string]adapter.Outbound{"ts": tsProxy},
			def:       tsProxy,
		},
		endpoint:       fakeClashEndpointManager{},
		urlTestHistory: urltest.NewHistoryStorage(),
	}

	req := httptest.NewRequest(http.MethodGet, "/diag?dump=true&logs=10", nil)
	rec := httptest.NewRecorder()
	getDiag(srv).ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	raw := rec.Body.String()
	require.NotContains(t, raw, "supersecret")
	require.NotContains(t, raw, "198.51.100.2")
	require.NotContains(t, raw, `"leak"`)
	require.Contains(t, raw, "10.9.0.2")
	require.Contains(t, raw, "pn 10 inflight 0")
}
