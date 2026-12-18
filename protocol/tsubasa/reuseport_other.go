//go:build !linux

package tsubasa

import "syscall"

const reusePortSupported = false

var reusePortControl func(network, address string, c syscall.RawConn) error
