package tracks

import (
	"os"

	"golang.org/x/sys/unix"
)

// renameExclusive refuses to replace an existing destination, including directories.
func renameExclusive(src, dst *os.Root, old, new string) error {
	from, err := src.Open(".")
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := dst.Open(".")
	if err != nil {
		return err
	}
	defer to.Close()
	return unix.RenameatxNp(int(from.Fd()), old, int(to.Fd()), new, unix.RENAME_EXCL)
}
