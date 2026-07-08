package securetoken

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

var coreBenchClaims = Claims{Issuer: "issuer", Subject: "subject", Audience: []string{"api"}, ExpiresAt: time.Now().Add(time.Hour).Unix(), IssuedAt: time.Now().Unix(), ID: "bench-jti", Scope: []string{"read", "write"}, Roles: []string{"admin"}, TenantID: "tenant-a"}

func BenchmarkAuthSignJSON(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := AuthSignJSON(key, coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthVerifyJSON(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	tok, _ := AuthSignJSON(key, coreBenchClaims, TokenOptions{})
	var out Claims
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = Claims{}
		if err := AuthVerifyJSON(context.Background(), tok, key, &out, ValidationPolicy{Issuer: "issuer", Audience: "api", RequireExp: true}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPublicSignJSON(b *testing.B) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := SignJSON(priv, coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPublicVerifyJSON(b *testing.B) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tok, _ := SignJSON(priv, coreBenchClaims, TokenOptions{})
	var out Claims
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = Claims{}
		if err := VerifyJSON(context.Background(), tok, pub, &out, ValidationPolicy{Issuer: "issuer", Audience: "api", RequireExp: true}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLocalEncryptJSON(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := EncryptJSON(key, coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLocalDecryptJSON(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	tok, _ := EncryptJSON(key, coreBenchClaims, TokenOptions{})
	var out Claims
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = Claims{}
		if err := DecryptJSON(context.Background(), tok, key, &out, ValidationPolicy{RequireExp: true}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthSignBytesAppendScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	payload := []byte(`{"iss":"issuer","sub":"subject","aud":["api"],"exp":4102444800}`)
	dst := make([]byte, 0, 512)
	scratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := AuthSignBytesAppendScratch(dst, scratch, key, payload, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthVerifyBytesScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	payload := []byte(`{"iss":"issuer","sub":"subject","aud":["api"],"exp":4102444800}`)
	tok, _ := AuthSignBytesAppendScratch(make([]byte, 0, 512), make([]byte, 0, 512), key, payload, TokenOptions{})
	scratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := AuthVerifyBytesScratch(tok, key, scratch, ValidationPolicy{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthSignClaims(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := AuthSignClaims(key, &coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthVerifyClaims(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	tok, _ := AuthSignClaims(key, &coreBenchClaims, TokenOptions{})
	var out Claims
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = Claims{}
		if err := AuthVerifyClaims(context.Background(), tok, key, &out, ValidationPolicy{Issuer: "issuer", Audience: "api", RequireExp: true}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLocalEncryptClaims(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := EncryptClaims(key, &coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLocalDecryptClaims(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	tok, _ := EncryptClaims(key, &coreBenchClaims, TokenOptions{})
	var out Claims
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = Claims{}
		if err := DecryptClaims(context.Background(), tok, key, &out, ValidationPolicy{RequireExp: true}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLocalCodecEncryptClaims(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := NewLocalCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := codec.EncryptClaims(&coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLocalCodecDecryptClaims(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := NewLocalCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	tok, _ := codec.EncryptClaims(&coreBenchClaims, TokenOptions{})
	var out Claims
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = Claims{}
		if err := codec.DecryptClaims(context.Background(), tok, &out, ValidationPolicy{RequireExp: true}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLocalCodecEncryptBytesAppendScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := NewLocalCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	payload := []byte(`{"iss":"issuer","sub":"subject","aud":["api"],"exp":4102444800}`)
	dst := make([]byte, 0, 512)
	scratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := codec.EncryptBytesAppendScratch(dst, scratch, payload, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLocalCodecDecryptBytesScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := NewLocalCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	payload := []byte(`{"iss":"issuer","sub":"subject","aud":["api"],"exp":4102444800}`)
	tok, _ := codec.EncryptBytesAppendScratch(make([]byte, 0, 512), make([]byte, 0, 512), payload, TokenOptions{})
	scratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := codec.DecryptBytesScratch(tok, scratch, ValidationPolicy{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthCodecSignClaimsAppendScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := NewAuthCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	dst := make([]byte, 0, 512)
	payloadScratch := make([]byte, 0, 512)
	macScratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := codec.SignClaimsAppendScratch(dst, payloadScratch, macScratch, &coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthCodecVerifyClaimsScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := NewAuthCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	tok, _ := codec.SignClaimsAppendScratch(make([]byte, 0, 512), make([]byte, 0, 512), make([]byte, 0, 512), &coreBenchClaims, TokenOptions{})
	scratch := make([]byte, 0, 512)
	var out Claims
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = Claims{}
		if err := codec.VerifyClaimsScratch(context.Background(), tok, scratch, &out, ValidationPolicy{Issuer: "issuer", Audience: "api", RequireExp: true}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLocalCodecEncryptClaimsAppendScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := NewLocalCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	dst := make([]byte, 0, 768)
	payloadScratch := make([]byte, 0, 512)
	cryptoScratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := codec.EncryptClaimsAppendScratch(dst, payloadScratch, cryptoScratch, &coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthSignJSONAppendScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	dst := make([]byte, 0, 512)
	payloadScratch := make([]byte, 0, 512)
	macScratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := AuthSignJSONAppendScratch(dst, payloadScratch, macScratch, key, coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPublicSignJSONAppendScratch(b *testing.B) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	dst := make([]byte, 0, 768)
	payloadScratch := make([]byte, 0, 512)
	signScratch := make([]byte, 0, 1024)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := SignJSONAppendScratch(dst, payloadScratch, signScratch, priv, coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLocalEncryptJSONAppendScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	dst := make([]byte, 0, 768)
	payloadScratch := make([]byte, 0, 512)
	cryptoScratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := EncryptJSONAppendScratch(dst, payloadScratch, cryptoScratch, key, coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLocalCodecEncryptJSONAppendScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := NewLocalCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	dst := make([]byte, 0, 768)
	payloadScratch := make([]byte, 0, 512)
	cryptoScratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := codec.EncryptJSONAppendScratch(dst, payloadScratch, cryptoScratch, coreBenchClaims, TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}
