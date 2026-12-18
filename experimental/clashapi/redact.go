package clashapi

import (
	"net/netip"
	"regexp"
	"strings"
)

var (
	reKeyValueSecret = regexp.MustCompile(`(?i)\b(password|psk|secret|token)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
	reJSONSecret     = regexp.MustCompile(`(?i)("(?:password|psk|secret|token)"\s*:\s*)"[^"]*"`)
	reBearerToken    = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	reTsubasaURI     = regexp.MustCompile(`tsubasa://[^/@\s]+@`)
	reIPv4Token      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reIPv6Candidate  = regexp.MustCompile(`\b[0-9a-fA-F:]{2,39}\b`)
)

func isSafeDiagnosticIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified()
}

func redactSensitive(text string, redactIPs bool) string {
	if text == "" {
		return ""
	}
	out := reTsubasaURI.ReplaceAllString(text, "tsubasa://<redacted>@")
	out = reBearerToken.ReplaceAllString(out, "Bearer <redacted>")
	out = reJSONSecret.ReplaceAllString(out, `${1}"<redacted>"`)
	out = reKeyValueSecret.ReplaceAllString(out, `$1=<redacted>`)
	if redactIPs {
		out = reIPv4Token.ReplaceAllStringFunc(out, func(tok string) string {
			addr, err := netip.ParseAddr(tok)
			if err != nil {
				return tok
			}
			if isSafeDiagnosticIP(addr) {
				return tok
			}
			return "<redacted-ip>"
		})
		out = reIPv6Candidate.ReplaceAllStringFunc(out, func(tok string) string {
			if strings.Count(tok, ":") < 2 {
				return tok
			}
			addr, err := netip.ParseAddr(tok)
			if err != nil || !addr.Is6() {
				return tok
			}
			if isSafeDiagnosticIP(addr) {
				return tok
			}
			return "<redacted-ip>"
		})
	}
	return out
}

func isSensitiveKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "password", "psk", "secret", "token", "authorization":
		return true
	default:
		return false
	}
}

func isServerKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "server", "servers", "remote", "remote_addr":
		return true
	default:
		return false
	}
}

func redactAny(v any, redactIPs bool) any {
	switch val := v.(type) {
	case string:
		return redactSensitive(val, redactIPs)
	case map[string]any:
		cp := make(map[string]any, len(val))
		for k, item := range val {
			if isSensitiveKey(k) {
				cp[k] = "<redacted>"
				continue
			}
			if redactIPs && isServerKey(k) {
				if s, ok := item.(string); ok && s != "" {
					cp[k] = redactSensitive(s, true)
					continue
				}
			}
			cp[k] = redactAny(item, redactIPs)
		}
		return cp
	case []any:
		cp := make([]any, len(val))
		for i, item := range val {
			cp[i] = redactAny(item, redactIPs)
		}
		return cp
	default:
		return v
	}
}
