//go:build windows

package adblock

import "unsafe"

func unsafeSliceFromAddr(addr uintptr, length int) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(addr)), length)
}
