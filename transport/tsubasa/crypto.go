// Package tsubasa's handshake and session cryptography moved to
// github.com/sagernet/sing-box/transport/tsubasa/crypto in the rc.3 port.
// This file is a compatibility shim for the names that existing package
// tsubasa code and tests still use unqualified. New code should import the
// crypto subpackage directly.
package tsubasa

import (
	"sync"

	"github.com/sagernet/sing-box/transport/tsubasa/crypto"
)

const (
	Overhead   = crypto.Overhead
	HeaderSize = crypto.HeaderSize
	MaxPaths   = crypto.MaxPaths
	PSKSize  = crypto.PSKSize
	HSPadTo  = crypto.HSPadTo
	HSMax    = crypto.HSMax

	// DefaultCapabilities is kept as the old package-level name for the
	// upstream crypto.Capabilities set.
	DefaultCapabilities = crypto.Capabilities

	CapPQ        = crypto.CapPQ
	CapStream    = crypto.CapStream
	CapDatagram  = crypto.CapDatagram
	CapCarry     = crypto.CapCarry
	CapHops      = crypto.CapHops
	Capabilities = crypto.Capabilities

	// ProtocolVersion and MinProtocolVersion keep the rc.2 names for the
	// handshake version numbers; crypto.Version and crypto.MinVersion are
	// the upstream rc.3 names.
	ProtocolVersion    = crypto.Version
	MinProtocolVersion = crypto.MinVersion

	keySize = crypto.PSKSize
	tagSize = 16 // mirrors crypto's unexported GCM tag size
)

type (
	Caps         = crypto.Caps
	VersionError = crypto.VersionError
	PacketMeta   = crypto.Packet
	Session      = crypto.Session
	Initiator    = crypto.Initiator
	Responder    = crypto.Responder
)

var (
	ErrShort        = crypto.ErrShort
	ErrNotInit      = crypto.ErrNotInit
	ErrAuth         = crypto.ErrAuth
	ErrStale        = crypto.ErrStale
	ErrReplay       = crypto.ErrReplay
	ErrWrongSession = crypto.ErrWrongSession
	ErrMalformed    = crypto.ErrMalformed
	ErrNoUpgrade    = crypto.ErrNoUpgrade
	ErrReplayTooOld = crypto.ErrReplayTooOld
)

var (
	NewInitiator      = crypto.NewInitiator
	NewResponder      = crypto.NewResponder
	NewMultiResponder = crypto.NewMultiResponder
	IsInit            = crypto.IsInit
	HandshakeSize     = crypto.HandshakeSize
	ParseCounter      = crypto.ParseCounter

	DerivePSK        = crypto.DerivePSK
	DerivePSKs       = crypto.DerivePSKs
	DerivePSKCached  = crypto.DerivePSKCached
	DerivePSKsCached = crypto.DerivePSKsCached
	ParsePSK        = crypto.ParsePSK
	FormatPSK       = crypto.FormatPSK
	PrimePSK        = crypto.PrimePSK
	PrimePSKs       = crypto.PrimePSKs
)

// legacyPSKCache exposes the crypto package's cache as the package-local
// derivedPSKCache variable that existing tsubasa tests inspect. Locker is the
// mutex guarding the live keys map, so locking derivedPSKCache locks the real
// cache.
type legacyPSKCache struct {
	sync.Locker
	keys map[string][]byte
}

var derivedPSKCache = legacyPSKCache{
	Locker: crypto.PSKCacheLock(),
	keys:   crypto.PSKCacheKeys(),
}
