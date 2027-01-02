//go:build !linux

package server

import "net"

func setBindAddressNoPort(_ *net.Dialer) {}
