package clashapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLocalGuard(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	guarded := localGuard(true)(okHandler)

	// Valid loopback requests without Origin (e.g., curl / desktop GUI).
	for _, tc := range []struct {
		remote string
		host   string
	}{
		{"127.0.0.1:54321", "127.0.0.1:9090"},
		{"[::1]:54321", "[::1]:9090"},
		{"127.0.0.1:54321", "localhost:9090"},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/proxies", nil)
		req.RemoteAddr = tc.remote
		req.Host = tc.host
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, "remote=%s host=%s", tc.remote, tc.host)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		require.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	}

	// Same-origin loopback Origin is allowed.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/proxies", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Host = "127.0.0.1:9090"
	req.Header.Set("Origin", "http://127.0.0.1:3000")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	// DNS rebinding: non-loopback Host header must be rejected.
	req = httptest.NewRequest(http.MethodGet, "http://evil.example:9090/proxies", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Host = "evil.example:9090"
	rec = httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)

	// Non-loopback RemoteAddr must be rejected.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/proxies", nil)
	req.RemoteAddr = "192.168.1.50:50000"
	req.Host = "127.0.0.1:9090"
	rec = httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)

	// Cross-site Sec-Fetch-Site rejected when enforceOrigin=true.
	req = httptest.NewRequest(http.MethodPut, "http://127.0.0.1:9090/proxies/GLOBAL", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Host = "127.0.0.1:9090"
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)

	// External Origin rejected when enforceOrigin=true.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/proxies", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Host = "127.0.0.1:9090"
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)

	// When enforceOrigin=false (explicit CORS configured), cross-origin is allowed
	// while DNS rebinding via Host is still blocked.
	relaxed := localGuard(false)(okHandler)
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/proxies", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Host = "127.0.0.1:9090"
	req.Header.Set("Origin", "https://yacd.haishan.me")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	relaxed.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	req = httptest.NewRequest(http.MethodGet, "http://evil.example:9090/proxies", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Host = "evil.example:9090"
	rec = httptest.NewRecorder()
	relaxed.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)
}

func TestAuthenticationConstantTime(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	auth := authentication("top-secret-123")(okHandler)

	// Valid Bearer token.
	req := httptest.NewRequest(http.MethodGet, "/proxies", nil)
	req.Header.Set("Authorization", "Bearer top-secret-123")
	rec := httptest.NewRecorder()
	auth.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	// Wrong length / wrong Bearer token.
	for _, hdr := range []string{"", "Basic top-secret-123", "Bearer wrong", "Bearer top-secret-12"} {
		req = httptest.NewRequest(http.MethodGet, "/proxies", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rec = httptest.NewRecorder()
		auth.ServeHTTP(rec, req)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	}

	// Valid WebSocket ?token=.
	req = httptest.NewRequest(http.MethodGet, "/logs?token=top-secret-123", nil)
	req.Header.Set("Upgrade", "websocket")
	rec = httptest.NewRecorder()
	auth.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	// Invalid WebSocket ?token=.
	req = httptest.NewRequest(http.MethodGet, "/logs?token=wrong", nil)
	req.Header.Set("Upgrade", "websocket")
	rec = httptest.NewRecorder()
	auth.ServeHTTP(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}
