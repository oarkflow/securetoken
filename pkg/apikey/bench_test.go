package apikey

import "testing"

func BenchmarkGenerateAPIKey(b *testing.B) {
	pepper := []byte("benchmark-pepper")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Generate(Policy{Environment: Live}, pepper); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyAPIKey(b *testing.B) {
	pepper := []byte("benchmark-pepper")
	g, _ := Generate(Policy{Environment: Live}, pepper)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := VerifyKey(g.Key, g.Hash, pepper); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseAPIKeyBytes(b *testing.B) {
	pepper := []byte("benchmark-pepper")
	g, _ := Generate(Policy{Environment: Live}, pepper)
	key := g.KeyBytes()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := ParseBytes(key); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyAPIKeyBytes(b *testing.B) {
	pepper := []byte("benchmark-pepper")
	g, _ := Generate(Policy{Environment: Live}, pepper)
	key := g.KeyBytes()
	hash := g.HashBytes()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := VerifyKeyBytes(key, hash, pepper); err != nil {
			b.Fatal(err)
		}
	}
}
