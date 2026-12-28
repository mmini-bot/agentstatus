//go:build !linux && !darwin

package mcpserver

import "io"

func newNonblockFallback(io.Writer) (nonblockWriter, bool) {
	return nil, false
}
