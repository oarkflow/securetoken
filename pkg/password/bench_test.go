package password

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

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

// trackPeakMemory polls runtime.MemStats periodically to capture peak allocated heap memory.
// It uses a 50ms interval to prevent excessive Stop-The-World latency across high goroutine counts.
func trackPeakMemory(stop <-chan struct{}, peak *uint64) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var ms runtime.MemStats
	for {
		select {
		case <-ticker.C:
			runtime.ReadMemStats(&ms)
			cur := atomic.LoadUint64(peak)
			if ms.Alloc > cur {
				atomic.StoreUint64(peak, ms.Alloc)
			}
		case <-stop:
			return
		}
	}
}

var argon2idBenchProfiles = []struct {
	name   string
	params Argon2idParams
}{
	{
		name:   "Default_64MB",
		params: DefaultArgon2idParams(), // 64 MB, Time=3, Parallelism=NumCPU (max 4)
	},
	{
		name: "RFC9106_19MB",
		params: Argon2idParams{
			Time:        2,
			MemoryKiB:   19 * 1024,
			Parallelism: 1,
			SaltLength:  16,
			KeyLength:   32,
		},
	},
	{
		name: "LowMem_8MB",
		params: Argon2idParams{
			Time:        1,
			MemoryKiB:   8 * 1024,
			Parallelism: 1,
			SaltLength:  16,
			KeyLength:   32,
		},
	},
}

// BenchmarkArgon2idHash measures total memory usage and execution time for single password hashing.
func BenchmarkArgon2idHash(b *testing.B) {
	pwd := []byte("correct horse battery staple")
	pepper := []byte("pepper")

	for _, profile := range argon2idBenchProfiles {
		profile := profile
		b.Run(profile.name, func(b *testing.B) {
			b.ReportAllocs()
			var mStart, mEnd runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&mStart)

			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := HashPasswordArgon2id(pwd, profile.params, pepper); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()

			runtime.ReadMemStats(&mEnd)
			totalAllocMB := float64(mEnd.TotalAlloc-mStart.TotalAlloc) / (1024 * 1024)
			b.ReportMetric(totalAllocMB/float64(b.N), "total-MB/op")
		})
	}
}

// BenchmarkArgon2idVerify measures total memory usage and execution time for single password checking (signin).
func BenchmarkArgon2idVerify(b *testing.B) {
	pwd := []byte("correct horse battery staple")
	pepper := []byte("pepper")

	for _, profile := range argon2idBenchProfiles {
		profile := profile
		hash, err := HashPasswordArgon2id(pwd, profile.params, pepper)
		if err != nil {
			b.Fatal(err)
		}

		b.Run(profile.name, func(b *testing.B) {
			b.ReportAllocs()
			var mStart, mEnd runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&mStart)

			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := VerifyPasswordArgon2id(hash, pwd, pepper); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()

			runtime.ReadMemStats(&mEnd)
			totalAllocMB := float64(mEnd.TotalAlloc-mStart.TotalAlloc) / (1024 * 1024)
			b.ReportMetric(totalAllocMB/float64(b.N), "total-MB/op")
		})
	}
}

// BenchmarkArgon2idConcurrent128_Signins benchmarks 128 concurrent signins (password verification).
// Each benchmark iteration releases 128 concurrent goroutines simultaneously and measures total memory
// allocated, peak memory in flight, and throughput.
func BenchmarkArgon2idConcurrent128_Signins(b *testing.B) {
	const concurrency = 128
	pwd := []byte("correct horse battery staple")
	pepper := []byte("pepper")

	for _, profile := range argon2idBenchProfiles {
		profile := profile
		hash, err := HashPasswordArgon2id(pwd, profile.params, pepper)
		if err != nil {
			b.Fatal(err)
		}

		b.Run(profile.name, func(b *testing.B) {
			b.ReportAllocs()

			var peakMem uint64
			stopSampling := make(chan struct{})
			go trackPeakMemory(stopSampling, &peakMem)

			var mStart, mEnd runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&mStart)

			b.ResetTimer()
			start := time.Now()

			for i := 0; i < b.N; i++ {
				var wg sync.WaitGroup
				startBarrier := make(chan struct{})
				wg.Add(concurrency)

				for j := 0; j < concurrency; j++ {
					go func() {
						defer wg.Done()
						<-startBarrier
						if err := VerifyPasswordArgon2id(hash, pwd, pepper); err != nil {
							b.Error(err)
						}
					}()
				}

				// Release all 128 concurrent signins at once
				close(startBarrier)
				wg.Wait()
			}
			b.StopTimer()
			elapsed := time.Since(start)
			close(stopSampling)

			runtime.ReadMemStats(&mEnd)
			totalAllocMB := float64(mEnd.TotalAlloc-mStart.TotalAlloc) / (1024 * 1024)
			peakMB := float64(atomic.LoadUint64(&peakMem)) / (1024 * 1024)
			totalSignins := float64(concurrency * b.N)
			signinsPerSec := totalSignins / elapsed.Seconds()

			b.ReportMetric(totalAllocMB/float64(b.N), "total-MB/op")
			b.ReportMetric(peakMB, "peak-MB")
			b.ReportMetric(signinsPerSec, "signins/s")
		})
	}
}

// BenchmarkArgon2idConcurrent128_Hashing benchmarks 128 concurrent password hashing operations.
// Each benchmark iteration releases 128 concurrent goroutines simultaneously to measure total memory
// allocated, peak memory in flight, and throughput during mass concurrent registration or password hashing.
func BenchmarkArgon2idConcurrent128_Hashing(b *testing.B) {
	const concurrency = 128
	pwd := []byte("correct horse battery staple")
	pepper := []byte("pepper")

	for _, profile := range argon2idBenchProfiles {
		profile := profile

		b.Run(profile.name, func(b *testing.B) {
			b.ReportAllocs()

			var peakMem uint64
			stopSampling := make(chan struct{})
			go trackPeakMemory(stopSampling, &peakMem)

			var mStart, mEnd runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&mStart)

			b.ResetTimer()
			start := time.Now()

			for i := 0; i < b.N; i++ {
				var wg sync.WaitGroup
				startBarrier := make(chan struct{})
				wg.Add(concurrency)

				for j := 0; j < concurrency; j++ {
					go func() {
						defer wg.Done()
						<-startBarrier
						if _, err := HashPasswordArgon2id(pwd, profile.params, pepper); err != nil {
							b.Error(err)
						}
					}()
				}

				// Release all 128 concurrent hashes at once
				close(startBarrier)
				wg.Wait()
			}
			b.StopTimer()
			elapsed := time.Since(start)
			close(stopSampling)

			runtime.ReadMemStats(&mEnd)
			totalAllocMB := float64(mEnd.TotalAlloc-mStart.TotalAlloc) / (1024 * 1024)
			peakMB := float64(atomic.LoadUint64(&peakMem)) / (1024 * 1024)
			totalHashes := float64(concurrency * b.N)
			hashesPerSec := totalHashes / elapsed.Seconds()

			b.ReportMetric(totalAllocMB/float64(b.N), "total-MB/op")
			b.ReportMetric(peakMB, "peak-MB")
			b.ReportMetric(hashesPerSec, "hashes/s")
		})
	}
}
