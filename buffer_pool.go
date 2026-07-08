package securetoken

import "sync"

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
	b = b[:0]
	*p = b
	byteBufferPool.Put(p)
}
