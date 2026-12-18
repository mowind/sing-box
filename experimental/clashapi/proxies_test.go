package clashapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type fakeClashOutbound struct {
	typ string
	tag string
}

func (f *fakeClashOutbound) Type() string           { return f.typ }
func (f *fakeClashOutbound) Tag() string            { return f.tag }
func (f *fakeClashOutbound) Network() []string      { return []string{N.NetworkTCP, N.NetworkUDP} }
func (f *fakeClashOutbound) Dependencies() []string { return nil }
func (f *fakeClashOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("not implemented")
}
func (f *fakeClashOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}

type fakeTsubasaClashProxy struct {
	fakeClashOutbound
	status     any
	retried    atomic.Int32
	probeDelay time.Duration
	probeErr   error
}

func (p *fakeTsubasaClashProxy) ProxyStatus() any {
	return p.status
}

func (p *fakeTsubasaClashProxy) ProxyDiag(includeDump bool) any {
	out := map[string]any{
		"loss": map[string]any{"wire_delivered": 100, "wire_lost": 2},
	}
	if includeDump {
		out["stream_dump"] = "pn 10 inflight 0"
	}
	return out
}

func (p *fakeTsubasaClashProxy) RetryUDP() {
	p.retried.Add(1)
}

func (p *fakeTsubasaClashProxy) Probe(ctx context.Context) (time.Duration, error) {
	if p.probeDelay > 0 {
		select {
		case <-time.After(p.probeDelay):
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	if p.probeErr != nil {
		return 0, p.probeErr
	}
	return 12 * time.Millisecond, nil
}

type fakeClashOutboundManager struct {
	outbounds map[string]adapter.Outbound
	def       adapter.Outbound
}

func (m *fakeClashOutboundManager) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (m *fakeClashOutboundManager) Outbounds() []adapter.Outbound {
	out := make([]adapter.Outbound, 0, len(m.outbounds))
	for _, o := range m.outbounds {
		out = append(out, o)
	}
	return out
}
func (m *fakeClashOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	o, ok := m.outbounds[tag]
	return o, ok
}
func (m *fakeClashOutboundManager) Default() adapter.Outbound { return m.def }
func (m *fakeClashOutboundManager) Create(context.Context, adapter.Router, log.ContextLogger, string, string, any) error {
	return nil
}

type fakeClashEndpointManager struct{}

func (fakeClashEndpointManager) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (fakeClashEndpointManager) StartEndpoint(adapter.Endpoint) error           { return nil }
func (fakeClashEndpointManager) Endpoints() []adapter.Endpoint                  { return nil }
func (fakeClashEndpointManager) Get(string) (adapter.Endpoint, bool)            { return nil, false }
func (fakeClashEndpointManager) Create(context.Context, adapter.Router, log.ContextLogger, string, string, any) error {
	return nil
}

func TestClashAPIProxyStatusProbeAndRetryUDP(t *testing.T) {
	tsProxy := &fakeTsubasaClashProxy{
		fakeClashOutbound: fakeClashOutbound{typ: "tsubasa-client", tag: "ts"},
		status: map[string]any{
			"ready":     true,
			"transport": "udp",
			"rtt_ms":    18,
		},
	}
	plainProxy := &fakeClashOutbound{typ: "direct", tag: "plain"}
	srv := &Server{
		outbound: &fakeClashOutboundManager{
			outbounds: map[string]adapter.Outbound{
				"ts":    tsProxy,
				"plain": plainProxy,
			},
			def: tsProxy,
		},
		endpoint:       fakeClashEndpointManager{},
		urlTestHistory: urltest.NewHistoryStorage(),
	}
	handler := proxyRouter(srv, nil)

	// GET /ts includes embedded "status" field.
	req := httptest.NewRequest(http.MethodGet, "/ts", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var proxyBody map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &proxyBody))
	statusObj, ok := proxyBody["status"].(map[string]any)
	require.True(t, ok, "expected status object on GET /{name}")
	require.Equal(t, true, statusObj["ready"])
	require.Equal(t, "udp", statusObj["transport"])

	// GET /ts/status returns status directly; /plain/status returns 404.
	req = httptest.NewRequest(http.MethodGet, "/ts/status", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &statusObj))
	require.Equal(t, float64(18), statusObj["rtt_ms"])

	req = httptest.NewRequest(http.MethodGet, "/plain/status", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNotFound, rec.Code)

	// GET /ts/diag returns diagnostics (with optional stream_dump when dump=true); /plain/diag returns 404.
	req = httptest.NewRequest(http.MethodGet, "/ts/diag?dump=true", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var diagObj map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &diagObj))
	require.NotNil(t, diagObj["loss"])
	require.Equal(t, "pn 10 inflight 0", diagObj["stream_dump"])

	req = httptest.NewRequest(http.MethodGet, "/plain/diag", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNotFound, rec.Code)

	// POST /ts/retry-udp triggers RetryUDP and returns 204; /plain/retry-udp returns 400.
	req = httptest.NewRequest(http.MethodPost, "/ts/retry-udp", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNoContent, rec.Code)
	require.Equal(t, int32(1), tsProxy.retried.Load())

	req = httptest.NewRequest(http.MethodPost, "/plain/retry-udp", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// GET /ts/probe returns delay in ms; timeout returns 504; error returns 503; unsupported returns 400.
	req = httptest.NewRequest(http.MethodGet, "/ts/probe?timeout=1000", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var probeBody map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &probeBody))
	require.Equal(t, float64(12), probeBody["delay"])

	tsProxy.probeDelay = 200 * time.Millisecond
	req = httptest.NewRequest(http.MethodGet, "/ts/probe?timeout=30", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusGatewayTimeout, rec.Code)

	tsProxy.probeDelay = 0
	tsProxy.probeErr = errors.New("handshake failed")
	req = httptest.NewRequest(http.MethodGet, "/ts/probe", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)

	req = httptest.NewRequest(http.MethodGet, "/ts/probe?timeout=bad", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	req = httptest.NewRequest(http.MethodGet, "/plain/probe", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}
