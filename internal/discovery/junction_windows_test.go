package discovery

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A directory junction can be created without the Windows symlink privilege.
func TestJunction(t *testing.T) {
	dir, root := tree(t)
	target := t.TempDir()
	link := filepath.Join(dir, "junction")
	if err := os.Mkdir(link, 0700); err != nil {
		t.Fatal(err)
	}
	name, err := syscall.UTF16PtrFromString(link)
	if err != nil {
		t.Fatal(err)
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	// REPARSE_DATA_BUFFER with a mount point substitute and print name.
	sub, _ := syscall.UTF16FromString(`\??\` + target)
	printName, _ := syscall.UTF16FromString(target)
	payload := append(sub, printName...)
	buf := make([]byte, 16+len(payload)*2)
	le := binary.LittleEndian
	le.PutUint32(buf, 0xa0000003)
	le.PutUint16(buf[4:], uint16(len(buf)-8))
	le.PutUint16(buf[10:], uint16(len(sub)*2-2))
	le.PutUint16(buf[12:], uint16(len(sub)*2))
	le.PutUint16(buf[14:], uint16(len(printName)*2-2))
	for i, v := range payload {
		le.PutUint16(buf[16+2*i:], v)
	}
	var returned uint32
	const setReparsePoint = 0x900a4
	err = syscall.DeviceIoControl(h, setReparsePoint, &buf[0], uint32(len(buf)), nil, 0, &returned, nil)
	syscall.CloseHandle(h)
	if err != nil {
		t.Skipf("junction unavailable: %v", err)
	}
	v := Walk(t.Context(), root, Defaults())
	if v.Links != 1 || len(v.Errors) != 0 {
		t.Fatal(v)
	}
	if r, err := Open(link); err == nil {
		r.Close()
		t.Fatal("accepted junction root")
	}
}
