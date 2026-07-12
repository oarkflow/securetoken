// Package securemem provides secure memory primitives for wiping sensitive data
// of any type: byte slices, strings, fixed-size arrays, structs, and arbitrary
// application variables including intermediate cryptographic state.
//
// All zeroing operations use a compiler-barrier technique that prevents
// dead-store elimination. The Go compiler is permitted to remove writes to
// memory that is never subsequently read. By touching the data through an
// opaque sink after zeroing, we ensure the compiler cannot prove the writes
// are dead stores.
//
// Use WipeBytes for byte slices, WipeString for strings, Wipe for any type
// via reflection, and the Wiper/WiperBytes/WiperString helpers for automatic
// cleanup with defer.
package securemem

import (
	"crypto/subtle"
	"reflect"
	"unsafe"
)

// wipeSink is an opaque sink that the compiler cannot optimise away.
// Assigning to it forces the compiler to treat preceding writes as observable.
var wipeSink byte

// barrierScratch is used to create compiler barriers for non-byte-slice types.
var barrierScratch [64]byte

// Wipe zeroes the memory of any value. It handles byte slices, strings,
// fixed-size arrays, structs, pointers, and maps. For struct types, it walks
// every field recursively and zeroes it. This is the universal entry point
// for wiping sensitive application variables.
//
// Example:
//
//	type SessionToken struct {
//	    Key    []byte
//	    Nonce  [12]byte
//	    Expires int64
//	}
//	token := SessionToken{Key: []byte("secret"), Nonce: [12]byte{1,2,3}}
//	securemem.Wipe(&token) // zeroes Key, Nonce, and Expires
func Wipe(ptr any) {
	if ptr == nil {
		return
	}
	v := reflect.ValueOf(ptr)
	if v.Kind() != reflect.Ptr || v.IsNil() {
		return
	}
	elem := v.Elem()
	wipeValue(elem)
	// Compiler barrier: ensure all preceding writes are observable.
	WipeBytesRead(barrierScratch[:1])
}

// wipeValue recursively zeroes any reflect.Value.
func wipeValue(v reflect.Value) {
	if !v.CanSet() {
		return
	}
	switch v.Kind() {
	case reflect.Slice:
		if v.IsNil() {
			return
		}
		// Zero the underlying array elements.
		for i := 0; i < v.Len(); i++ {
			wipeValue(v.Index(i))
		}
		// Zero the slice header (pointer, len, cap).
		sh := (*reflect.SliceHeader)(unsafe.Pointer(v.UnsafeAddr()))
		sh.Data = 0
		sh.Len = 0
		sh.Cap = 0

	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			wipeValue(v.Index(i))
		}

	case reflect.String:
		if v.Len() == 0 {
			return
		}
		sh := (*reflect.StringHeader)(unsafe.Pointer(v.UnsafeAddr()))
		if sh.Data == 0 {
			return
		}
		b := unsafe.Slice((*byte)(unsafe.Pointer(sh.Data)), sh.Len)
		for i := range b {
			b[i] = 0
		}
		sh.Data = 0
		sh.Len = 0

	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			wipeValue(v.Field(i))
		}

	case reflect.Ptr:
		if v.IsNil() {
			return
		}
		wipeValue(v.Elem())

	case reflect.Map:
		if v.IsNil() {
			return
		}
		iter := v.MapRange()
		for iter.Next() {
			wipeValue(iter.Value())
		}
		v.SetZero()

	case reflect.Interface:
		if v.IsNil() {
			return
		}
		wipeValue(v.Elem())

	case reflect.Bool:
		v.SetBool(false)

	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(0)

	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		v.SetUint(0)

	case reflect.Float32, reflect.Float64:
		v.SetFloat(0)

	case reflect.Complex64, reflect.Complex128:
		v.SetComplex(0)
	}
}

// WipeBytes zeroes b in a way that resists compiler dead-store elimination.
// After WipeBytes returns, every byte in b is guaranteed to be 0x00.
func WipeBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	for i := range b {
		b[i] = 0
	}
	WipeBytesRead(b)
}

// WipeString zeroes the backing memory of a string. This is inherently unsafe
// because Go strings are immutable. It uses unsafe to obtain a mutable view.
// The caller must ensure the string is not used after WipeString returns and
// that no other references to the same underlying memory exist.
func WipeString(s *string) {
	if s == nil || len(*s) == 0 {
		return
	}
	b := unsafe.Slice(unsafe.StringData(*s), len(*s))
	for i := range b {
		b[i] = 0
	}
	WipeBytesRead(b)
}

// WipeCompare performs a constant-time comparison of a and b, then wipes both.
// Returns 1 if equal, 0 otherwise.
func WipeCompare(a, b []byte) int {
	result := subtle.ConstantTimeCompare(a, b)
	WipeBytes(a)
	WipeBytes(b)
	return result
}

// SecureZero overwrites b with 0xFF, then 0x00, then applies a compiler
// barrier. This multi-pass overwrite makes it harder for cold-boot or
// memory-dump attacks to recover original values from DRAM residue.
func SecureZero(b []byte) {
	if len(b) == 0 {
		return
	}
	for i := range b {
		b[i] = 0xff
	}
	for i := range b {
		b[i] = 0x00
	}
	WipeBytesRead(b)
}

// SecureOverwrite overwrites b with a noise pattern, then zeroes it.
// This is the strongest overwriting pattern and is suitable for keys and
// passwords that may be subject to memory forensics.
func SecureOverwrite(b []byte) {
	if len(b) == 0 {
		return
	}
	// Pass 1: 0xAA pattern
	for i := range b {
		b[i] = 0xaa
	}
	// Pass 2: 0x55 pattern (inverted)
	for i := range b {
		b[i] = 0x55
	}
	// Pass 3: zero
	for i := range b {
		b[i] = 0x00
	}
	WipeBytesRead(b)
}

// WipeBytesRead is a no-op function that "reads" the byte slice. It is
// exported so that other packages can use it as an explicit compiler barrier
// after zeroing sensitive buffers.
//
//go:nosplit
//go:nocheckptr
func WipeBytesRead(b []byte) {
	if len(b) > 0 {
		wipeSink = b[0]
	}
	_ = wipeSink
}

// ZeroFixed zeros a fixed-size byte array pointer with compiler barrier.
func ZeroFixed(b *[64]byte) {
	if b == nil {
		return
	}
	for i := range b {
		b[i] = 0
	}
	WipeBytesRead(b[:])
}

// ZeroFixed32 zeros a 32-byte array pointer with compiler barrier.
func ZeroFixed32(b *[32]byte) {
	if b == nil {
		return
	}
	for i := range b {
		b[i] = 0
	}
	WipeBytesRead(b[:])
}

// ZeroFixed96 zeros a 96-byte array pointer with compiler barrier.
func ZeroFixed96(b *[96]byte) {
	if b == nil {
		return
	}
	for i := range b {
		b[i] = 0
	}
	WipeBytesRead(b[:])
}

// ZeroFixed128 zeros a 128-byte array pointer with compiler barrier.
func ZeroFixed128(b *[128]byte) {
	if b == nil {
		return
	}
	for i := range b {
		b[i] = 0
	}
	WipeBytesRead(b[:])
}

// ZeroFixed1024 zeros a 1024-byte array pointer with compiler barrier.
func ZeroFixed1024(b *[1024]byte) {
	if b == nil {
		return
	}
	for i := range b {
		b[i] = 0
	}
	WipeBytesRead(b[:])
}

// ZeroStruct zeroes all fields of a struct via reflection. The struct must
// be passed as a pointer for the fields to be settable. Nested structs are
// walked recursively.
func ZeroStruct(s any) {
	Wipe(s)
}

// Wiper creates a cleanup function that zeroes the target when called.
// Use with defer for automatic cleanup of sensitive variables.
//
// Example:
//
//	func handleKey(key []byte) {
//	    defer securemem.Wiper(&key)()
//	    // ... use key ...
//	}
func Wiper(target any) func() {
	return func() {
		Wipe(target)
	}
}

// WiperBytes returns a cleanup function that zeroes a byte slice.
//
// Example:
//
//	func process(secret []byte) {
//	    defer securemem.WiperBytes(secret)()
//	    // ... use secret ...
//	}
func WiperBytes(b []byte) func() {
	return func() {
		WipeBytes(b)
	}
}

// WiperString returns a cleanup function that zeroes a string's backing memory.
//
// Example:
//
//	func processKey(keyStr string) {
//	    defer securemem.WiperString(&keyStr)()
//	    // ... use keyStr ...
//	}
func WiperString(s *string) func() {
	return func() {
		WipeString(s)
	}
}

// WipeSlice zeroes every element of a slice and then nils the slice header.
func WipeSlice[S ~[]E, E any](s *S) {
	if s == nil || *s == nil {
		return
	}
	for i := range *s {
		Wipe(&(*s)[i])
	}
	*s = nil
}
