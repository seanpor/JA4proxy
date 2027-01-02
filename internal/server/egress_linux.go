//go:build linux

package server

import (
	"net"
	"syscall"
)

func setBindAddressNoPort(d *net.Dialer) {
	const ipBindAddressNoPort = 24 // IP_BIND_ADDRESS_NO_PORT on Linux
	d.Control = func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		_ = c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBindAddressNoPort, 1)
		})
		return sockErr
	}
}
