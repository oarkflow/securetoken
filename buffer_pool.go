package securetoken

import (
	"sync"

	"github.com/oarkflow/securetoken/securemem"
)

const pooledBufferCap = 4096

var byteBufferPool = sync.Pool{New: func() any {
	b := make([]byte, 0, pooledBufferCap)
	return &b
}}

func getPooledBuffer() *[]byte {
	p := byteBufferPool.Get().(*[]byte)
	b := (*p)[:0]
	*p = b
	return p
}

func putPooledBuffer(p *[]byte) {
	if p == nil {
		return
	}
	b := *p
	if cap(b) > pooledBufferCap*4 {
		return
	}
	// Wipe buffer contents before returning to pool to prevent data leakage
	// between consumers. This uses the compiler-barrier-safe wipe to ensure
	// the zeroing is not optimised away.
	if len(b) > 0 {
		securemem.WipeBytes(b)
	}
	b = b[:0]
	*p = b
	byteBufferPool.Put(p)
}
