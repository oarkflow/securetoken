package compare

import (
	"context"
	stded25519 "crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/o1egl/paseto"
	securetoken "github.com/oarkflow/securetoken"
	xed25519 "golang.org/x/crypto/ed25519"
)

var benchClaims = securetoken.Claims{Issuer: "issuer", Subject: "subject", Audience: []string{"api"}, ExpiresAt: time.Now().Add(time.Hour).Unix(), IssuedAt: time.Now().Unix(), ID: "bench-jti", Scope: []string{"read", "write"}, Roles: []string{"admin"}, TenantID: "tenant-a"}
var benchPolicy = securetoken.ValidationPolicy{Issuer: "issuer", Audience: "api", RequireExp: true}

func BenchmarkSecureTokenAuthSign(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := securetoken.NewAuthCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	dst := make([]byte, 0, 512)
	payloadScratch := make([]byte, 0, 512)
	macScratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := codec.SignClaimsAppendScratch(dst, payloadScratch, macScratch, &benchClaims, securetoken.TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureTokenAuthVerify(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := securetoken.NewAuthCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	tok, _ := codec.SignClaimsAppendScratch(make([]byte, 0, 512), make([]byte, 0, 512), make([]byte, 0, 512), &benchClaims, securetoken.TokenOptions{})
	var out securetoken.Claims
	scratch := make([]byte, 0, 512)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = securetoken.Claims{}
		if err := codec.VerifyClaimsScratch(context.Background(), tok, scratch, &out, benchPolicy); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureTokenAuthSignJSON_Generic(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := securetoken.AuthSignJSON(key, benchClaims, securetoken.TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureTokenAuthVerifyJSON_Generic(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	tok, _ := securetoken.AuthSignJSON(key, benchClaims, securetoken.TokenOptions{})
	var out securetoken.Claims
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = securetoken.Claims{}
		if err := securetoken.AuthVerifyJSON(context.Background(), tok, key, &out, benchPolicy); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureTokenAuthSignAppendScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := securetoken.NewAuthCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	payload := securetoken.AppendClaimsJSON(make([]byte, 0, 256), &benchClaims)
	dst := make([]byte, 0, 512)
	scratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := codec.SignBytesAppendScratch(dst, scratch, payload, securetoken.TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureTokenAuthVerifyBytesScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := securetoken.NewAuthCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	payload := securetoken.AppendClaimsJSON(make([]byte, 0, 256), &benchClaims)
	tok, _ := codec.SignBytesAppendScratch(make([]byte, 0, 512), make([]byte, 0, 512), payload, securetoken.TokenOptions{})
	scratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := codec.VerifyBytesScratch(tok, scratch, securetoken.ValidationPolicy{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkJWT_HS256_Sign(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	claims := jwt.MapClaims{"iss": "issuer", "sub": "subject", "aud": []string{"api"}, "exp": benchClaims.ExpiresAt, "iat": benchClaims.IssuedAt, "jti": "bench-jti", "tenant_id": "tenant-a"}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkJWT_HS256_Verify(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	claims := jwt.MapClaims{"iss": "issuer", "sub": "subject", "aud": []string{"api"}, "exp": benchClaims.ExpiresAt, "iat": benchClaims.IssuedAt, "jti": "bench-jti", "tenant_id": "tenant-a"}
	tok, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := jwt.Parse(tok, func(*jwt.Token) (interface{}, error) { return key, nil }, jwt.WithIssuer("issuer"), jwt.WithAudience("api"))
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureTokenPublicSign(b *testing.B) {
	_, priv, _ := stded25519.GenerateKey(rand.Reader)
	dst := make([]byte, 0, 768)
	payloadScratch := make([]byte, 0, 512)
	signScratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := securetoken.SignClaimsAppendScratch(dst, payloadScratch, signScratch, priv, &benchClaims, securetoken.TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureTokenPublicVerify(b *testing.B) {
	pub, priv, _ := stded25519.GenerateKey(rand.Reader)
	tok, _ := securetoken.SignClaimsAppendScratch(make([]byte, 0, 768), make([]byte, 0, 512), make([]byte, 0, 512), priv, &benchClaims, securetoken.TokenOptions{})
	var out securetoken.Claims
	scratch := make([]byte, 0, 768)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = securetoken.Claims{}
		if err := securetoken.VerifyClaimsScratch(context.Background(), tok, pub, scratch, &out, benchPolicy); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPasetoV2PublicSign(b *testing.B) {
	_, priv, _ := xed25519.GenerateKey(rand.Reader)
	v2 := paseto.NewV2()
	jsonToken := paseto.JSONToken{Issuer: "issuer", Subject: "subject", Audience: "api", Expiration: time.Now().Add(time.Hour), IssuedAt: time.Now(), Jti: "bench-jti"}
	footer := ""
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := v2.Sign(priv, jsonToken, footer); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPasetoV2PublicVerify(b *testing.B) {
	pub, priv, _ := xed25519.GenerateKey(rand.Reader)
	v2 := paseto.NewV2()
	jsonToken := paseto.JSONToken{Issuer: "issuer", Subject: "subject", Audience: "api", Expiration: time.Now().Add(time.Hour), IssuedAt: time.Now(), Jti: "bench-jti"}
	footer := ""
	tok, _ := v2.Sign(priv, jsonToken, footer)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out paseto.JSONToken
		var f string
		if err := v2.Verify(tok, pub, &out, &f); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureTokenLocalEncrypt(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := securetoken.NewLocalCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	dst := make([]byte, 0, 768)
	payloadScratch := make([]byte, 0, 512)
	cryptoScratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := codec.EncryptClaimsAppendScratch(dst, payloadScratch, cryptoScratch, &benchClaims, securetoken.TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureTokenLocalDecrypt(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := securetoken.NewLocalCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	tok, _ := codec.EncryptClaimsAppendScratch(make([]byte, 0, 768), make([]byte, 0, 512), make([]byte, 0, 512), &benchClaims, securetoken.TokenOptions{})
	var out securetoken.Claims
	scratch := make([]byte, 0, 768)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = securetoken.Claims{}
		if err := codec.DecryptClaimsScratch(context.Background(), tok, scratch, &out, securetoken.ValidationPolicy{RequireExp: true}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureTokenLocalEncryptAppendScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := securetoken.NewLocalCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	payload := securetoken.AppendClaimsJSON(make([]byte, 0, 256), &benchClaims)
	dst := make([]byte, 0, 512)
	scratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		if _, err := codec.EncryptBytesAppendScratch(dst, scratch, payload, securetoken.TokenOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureTokenLocalDecryptBytesScratch(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	codec, err := securetoken.NewLocalCodec(key)
	if err != nil {
		b.Fatal(err)
	}
	payload := securetoken.AppendClaimsJSON(make([]byte, 0, 256), &benchClaims)
	tok, _ := codec.EncryptBytesAppendScratch(make([]byte, 0, 512), make([]byte, 0, 512), payload, securetoken.TokenOptions{})
	scratch := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := codec.DecryptBytesScratch(tok, scratch, securetoken.ValidationPolicy{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPasetoV2LocalEncrypt(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	v2 := paseto.NewV2()
	jsonToken := paseto.JSONToken{Issuer: "issuer", Subject: "subject", Audience: "api", Expiration: time.Now().Add(time.Hour), IssuedAt: time.Now(), Jti: "bench-jti"}
	footer := ""
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := v2.Encrypt(key, jsonToken, footer); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPasetoV2LocalDecrypt(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	v2 := paseto.NewV2()
	jsonToken := paseto.JSONToken{Issuer: "issuer", Subject: "subject", Audience: "api", Expiration: time.Now().Add(time.Hour), IssuedAt: time.Now(), Jti: "bench-jti"}
	footer := ""
	tok, _ := v2.Encrypt(key, jsonToken, footer)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out paseto.JSONToken
		var f string
		if err := v2.Decrypt(tok, key, &out, &f); err != nil {
			b.Fatal(err)
		}
	}
}
