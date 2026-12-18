package clashapi

import (
	"encoding/json"
	"net/http"
	"runtime"
	"strconv"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"

	"github.com/go-chi/render"
)

type diagProxyEntry struct {
	Tag    string `json:"tag"`
	Type   string `json:"type"`
	Status any    `json:"status,omitempty"`
	Diag   any    `json:"diag,omitempty"`
}

type diagLogLine struct {
	Seq     uint64    `json:"seq"`
	Type    string    `json:"type"`
	Time    time.Time `json:"time"`
	Payload string    `json:"payload"`
}

type diagBundle struct {
	Version       string           `json:"version"`
	GoVersion     string           `json:"go_version"`
	OS            string           `json:"os"`
	Arch          string           `json:"arch"`
	GeneratedAt   time.Time        `json:"generated_at"`
	UptimeSec     int64            `json:"uptime_sec"`
	Goroutines    int              `json:"goroutines"`
	MemAllocBytes uint64           `json:"mem_alloc_bytes"`
	MemSysBytes   uint64           `json:"mem_sys_bytes"`
	Proxies       []diagProxyEntry `json:"proxies,omitempty"`
	Logs          []diagLogLine    `json:"logs"`
}

func normalizeDiagValue(v any, redactIPs bool) any {
	if v == nil {
		return nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return redactAny(v, redactIPs)
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return redactAny(v, redactIPs)
	}
	return redactAny(generic, redactIPs)
}

func getDiag(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		includeDump := q.Get("dump") == "true" || q.Get("dump") == "1"
		redactIPs := q.Get("redact_ips") != "false" && q.Get("redact_ips") != "0"

		logLimit := 100
		if raw := q.Get("logs"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 0 {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, ErrBadRequest)
				return
			}
			if parsed > defaultLogRingCapacity {
				parsed = defaultLogRingCapacity
			}
			logLimit = parsed
		}

		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)

		now := time.Now()
		uptime := int64(0)
		if !server.startedAt.IsZero() {
			uptime = int64(now.Sub(server.startedAt).Seconds())
		}

		var detours []adapter.Outbound
		if server.outbound != nil {
			for _, o := range server.outbound.Outbounds() {
				if o.Tag() != "" {
					detours = append(detours, o)
				}
			}
		}
		if server.endpoint != nil {
			for _, ep := range server.endpoint.Endpoints() {
				if ep.Tag() != "" {
					detours = append(detours, ep)
				}
			}
		}

		proxies := make([]diagProxyEntry, 0)
		for _, detour := range detours {
			sp, hasStatus := detour.(proxyStatusProvider)
			dp, hasDiag := detour.(proxyDiagProvider)
			if !hasStatus && !hasDiag {
				continue
			}
			entry := diagProxyEntry{
				Tag:  detour.Tag(),
				Type: detour.Type(),
			}
			if hasStatus {
				entry.Status = normalizeDiagValue(sp.ProxyStatus(), redactIPs)
			}
			if hasDiag {
				entry.Diag = normalizeDiagValue(dp.ProxyDiag(includeDump), redactIPs)
			}
			proxies = append(proxies, entry)
		}

		logLines := make([]diagLogLine, 0)
		if server.logRing != nil && logLimit > 0 {
			for _, item := range server.logRing.Tail(logLimit, log.LevelTrace) {
				logLines = append(logLines, diagLogLine{
					Seq:     item.Seq,
					Type:    item.Type,
					Time:    item.Time,
					Payload: redactSensitive(item.Payload, redactIPs),
				})
			}
		}

		w.Header().Set("Cache-Control", "no-store")
		render.JSON(w, r, diagBundle{
			Version:       "sing-box " + C.Version,
			GoVersion:     runtime.Version(),
			OS:            runtime.GOOS,
			Arch:          runtime.GOARCH,
			GeneratedAt:   now,
			UptimeSec:     uptime,
			Goroutines:    runtime.NumGoroutine(),
			MemAllocBytes: mem.Alloc,
			MemSysBytes:   mem.Sys,
			Proxies:       proxies,
			Logs:          logLines,
		})
	}
}
