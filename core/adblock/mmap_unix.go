//go:build unix

package adblock

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// mmapFd maps a region of a file descriptor into memory, properly aligning
// the offset to the operating system's page size (supporting 4KB and 16KB on Android 15+).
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

	data, err := unix.Mmap(fd, alignedOffset, int(alignedLength), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return nil, nil, fmt.Errorf("mmap fd %d offset %d len %d failed: %w", fd, offset, length, err)
	}

	cleanSlice := data[diff : diff+length]
	cleanup := func() {
		_ = unix.Munmap(data)
	}
	return cleanSlice, cleanup, nil
}
