//go:build linux || darwin

package main

import (
	"os"
	"syscall"
)

// openAppendLogFile opens path for appending. The created file is readable and
// writable only by the owner, and symlinks are rejected. The standard
// /dev/stderr and /dev/stdout paths are exempt because they are symlinks on
// Linux and are documented usage.
func openAppendLogFile(path string) (*os.File, error) {
	flags := os.O_WRONLY | os.O_CREATE | os.O_APPEND
	if path != "/dev/stderr" && path != "/dev/stdout" {
		flags |= syscall.O_NOFOLLOW
	}
	return os.OpenFile(path, flags, 0o600)
}
