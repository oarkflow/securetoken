package password

// OWASPPolicy returns the preferred password policy for general production use:
// Argon2id, random salt, optional pepper, minimum length, max byte cap, and
// optional NIST-style blocklist checking.
func OWASPPolicy(pepper []byte, blocklist Blocklist) HashPolicy {
	p := DefaultHashPolicy()
	p.Algorithm = AlgorithmArgon2id
	p.Pepper = pepper
	p.Blocklist = blocklist
	p.MinPasswordBytes = 8
	p.MaxPasswordBytes = 4096
	return p
}

// FIPSPolicy returns a FIPS-oriented password policy using PBKDF2-HMAC-SHA256
// with the OWASP recommended minimum iteration count. FIPS validation still
// depends on the runtime cryptographic module, not this source package alone.
func FIPSPolicy(pepper []byte, blocklist Blocklist) HashPolicy {
	p := DefaultHashPolicy()
	p.Algorithm = AlgorithmPBKDF2
	p.Pepper = pepper
	p.Blocklist = blocklist
	p.MinPasswordBytes = 8
	p.MaxPasswordBytes = 4096
	p.DenyDowngrade = false
	return p
}
