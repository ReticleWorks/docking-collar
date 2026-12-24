//go:build unix

package authority

import (
	"os"
	"syscall"
)

func openPolicy(filename string) (*os.File, error) {
	return os.OpenFile(filename, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}
