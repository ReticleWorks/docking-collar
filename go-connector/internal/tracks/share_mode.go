package tracks

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"syscall"
)

const shareDirMode os.FileMode = 0700

// A replacement can only narrow the old permission bits. The kernel also applies umask.
func stageMode(old image) os.FileMode {
	if old.info != nil {
		return old.info.Mode().Perm()
	}
	return 0600
}
func makeTrash(j *Jail) error {
	err := j.Mkdir(".connector-trash", 0700)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}
func trustedTrash(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.IsDir() && info.Mode()&os.ModeSymlink == 0 && int(st.Uid) == os.Geteuid() && info.Mode().Perm() == 0700
}
func syncDir(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
