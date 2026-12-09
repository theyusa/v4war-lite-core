//go:build windows

package adblock

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// mmapFd maps a region of a file handle on Windows while honoring OS page-size alignment.
func mmapFd(fd int, offset int64, length int64) ([]byte, func(), error) {
	if length <= 0 {
		return nil, func() {}, nil
	}
	if fd < 0 {
		return nil, nil, fmt.Errorf("invalid fd %d", fd)
	}
	pageSize := int64(os.Getpagesize())
	alignedOffset := (offset / pageSize) * pageSize
	diff := offset - alignedOffset
	alignedLength := length + diff

	h := windows.Handle(fd)
	mapping, err := windows.CreateFileMapping(h, nil, windows.PAGE_READONLY, 0, 0, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("CreateFileMapping fd %d failed: %w", fd, err)
	}
	defer windows.CloseHandle(mapping)

	addr, err := windows.MapViewOfFile(mapping, windows.FILE_MAP_READ, uint32(alignedOffset>>32), uint32(alignedOffset), uintptr(alignedLength))
	if err != nil {
		return nil, nil, fmt.Errorf("MapViewOfFile fd %d offset %d len %d failed: %w", fd, offset, length, err)
	}

	mapped := unsafeSliceFromAddr(addr, int(alignedLength))
	cleanSlice := mapped[diff : diff+length]
	cleanup := func() {
		_ = windows.UnmapViewOfFile(addr)
	}
	return cleanSlice, cleanup, nil
}
