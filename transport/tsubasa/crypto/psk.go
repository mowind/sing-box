package crypto

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
)

var derivedPSKCache = struct {
	sync.Mutex
	keys map[string][]byte
}{keys: make(map[string][]byte)}

// DerivePSKCached returns DerivePSK(password), memoized across calls.
func DerivePSKCached(password string) []byte {
	derivedPSKCache.Lock()
	defer derivedPSKCache.Unlock()
	if k, ok := derivedPSKCache.keys[password]; ok {
		return append([]byte(nil), k...)
	}
	k := DerivePSK(password)
	derivedPSKCache.keys[password] = k
	return append([]byte(nil), k...)
}

// ParsePSK decodes a 32-byte pre-shared key from base64 (std, raw, url, raw-url)
// or 64-character hex.
func ParsePSK(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("tsubasa: empty psk")
	}
	if len(s) == PSKSize*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == PSKSize {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == PSKSize {
			return b, nil
		}
	}
	return nil, fmt.Errorf("tsubasa: psk must be a 32-byte base64 or 64-char hex string")
}

// FormatPSK encodes a 32-byte PSK as standard base64.
func FormatPSK(psk []byte) string {
	return base64.StdEncoding.EncodeToString(psk)
}

// PrimePSK pre-populates the DerivePSKCached cache for password with a
// pre-derived 32-byte key so subsequent derivations avoid Argon2id memory use.
func PrimePSK(password string, psk []byte) error {
	if password == "" {
		return errors.New("tsubasa: password must not be empty")
	}
	if len(psk) != PSKSize {
		return fmt.Errorf("tsubasa: PSK must be %d bytes, got %d", PSKSize, len(psk))
	}
	derivedPSKCache.Lock()
	derivedPSKCache.keys[password] = append([]byte(nil), psk...)
	derivedPSKCache.Unlock()
	return nil
}

// PrimePSKs atomically validates and primes a map of password -> 32-byte PSK.
func PrimePSKs(keys map[string][]byte) error {
	for password, psk := range keys {
		if password == "" {
			return errors.New("tsubasa: password must not be empty")
		}
		if len(psk) != PSKSize {
			return fmt.Errorf("tsubasa: PSK must be %d bytes, got %d", PSKSize, len(psk))
		}
	}
	derivedPSKCache.Lock()
	for password, psk := range keys {
		derivedPSKCache.keys[password] = append([]byte(nil), psk...)
	}
	derivedPSKCache.Unlock()
	return nil
}

// PSKCacheLock returns the mutex guarding the derived-PSK cache. It exists so
// the legacy package tsubasa shim can expose the cache as derivedPSKCache to
// existing tests without duplicating state.
func PSKCacheLock() sync.Locker {
	return &derivedPSKCache.Mutex
}

// PSKCacheKeys returns the live map of derived PSKs. The caller must hold
// PSKCacheLock; it exists for the legacy package tsubasa shim.
func PSKCacheKeys() map[string][]byte {
	return derivedPSKCache.keys
}
