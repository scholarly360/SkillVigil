//go:build unix

package discovery

import (
	"os"
	"syscall"
)

const readFlags = os.O_RDONLY | syscall.O_NONBLOCK

func multipleLinks(f *os.File) (bool, error) {
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	return info.Sys().(*syscall.Stat_t).Nlink > 1, nil
}

func linked(info os.FileInfo) bool { return info.Mode()&os.ModeSymlink != 0 }
