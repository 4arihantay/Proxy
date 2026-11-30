//go:build !windows

package main

import "syscall"

func bindSocketInterface(_ string, _ syscall.RawConn, _ int) error {
	return nil
}
