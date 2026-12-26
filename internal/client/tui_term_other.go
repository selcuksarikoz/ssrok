//go:build !windows && !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package client

const (
	ioctlReadTermios  = 0
	ioctlWriteTermios = 0
)
