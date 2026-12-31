package cli

import (
	"golang.org/x/sys/windows"
	"os"
)

// Resolve the opened object directly. A restricted Windows account may
// be able to open it without being able to enumerate every ancestor.
func canonical(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	if n >= uint32(len(buf)) {
		return "", os.ErrInvalid
	}
	return windows.UTF16ToString(buf[:n]), nil
}
