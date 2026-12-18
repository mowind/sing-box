package clashapi

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

func isLoopbackListenAddr(listenAddr string) bool {
	if listenAddr == "" {
		return false
	}
	host := listenAddr
	if h, _, err := net.SplitHostPort(listenAddr); err == nil {
		host = h
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func loopbackAddr(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func originIsLoopback(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return false
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// localGuard defends loopback-bound control planes against DNS rebinding
// (non-loopback Host header) and cross-site browser CSRF requests.
func localGuard(enforceOrigin bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if !loopbackAddr(r.RemoteAddr) {
				http.Error(w, "control plane is loopback-only", http.StatusForbidden)
				return
			}
			if !originIsLoopback("http://" + r.Host) {
				http.Error(w, "control plane requires a loopback host", http.StatusForbidden)
				return
			}
			if enforceOrigin {
				if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
					http.Error(w, "cross-site request blocked", http.StatusForbidden)
					return
				}
				if o := r.Header.Get("Origin"); o != "" && !originIsLoopback(o) {
					http.Error(w, "cross-origin request blocked", http.StatusForbidden)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
