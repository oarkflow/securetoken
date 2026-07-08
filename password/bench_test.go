package password

import "testing"

func BenchmarkGeneratePassword(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Generate(GeneratorPolicy{Length: 32, AvoidAmbiguous: true}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHashPasswordPBKDF2_1000(b *testing.B) {
	params := PBKDF2Params{Iterations: 1000, SaltLength: 16, KeyLength: 32}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := HashPassword([]byte("correct horse battery staple"), params, []byte("pepper")); err != nil {
			b.Fatal(err)
		}
	}
}
