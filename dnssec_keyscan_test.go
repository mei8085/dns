package dns

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// keyMaterial bundles a DNSKEY record with the BIND private-key text of its key.
type keyMaterial struct {
	key  *DNSKEY
	priv crypto.PrivateKey
	text string
}

func newKeyMaterial(t *testing.T, algorithm uint8, bits int) *keyMaterial {
	t.Helper()
	key := new(DNSKEY)
	key.Hdr.Rrtype = TypeDNSKEY
	key.Hdr.Name = "miek.nl."
	key.Hdr.Class = ClassINET
	key.Hdr.Ttl = 14400
	key.Flags = 256
	key.Protocol = 3
	key.Algorithm = algorithm
	priv, err := key.Generate(bits)
	if err != nil {
		t.Fatalf("failure to generate %s key: %v", AlgorithmToString[algorithm], err)
	}
	return &keyMaterial{key: key, priv: priv, text: key.PrivateKeyString(priv)}
}

func pairingAlgorithms() []struct {
	algorithm uint8
	bits      int
} {
	return []struct {
		algorithm uint8
		bits      int
	}{
		{RSASHA1, 1024},
		{RSASHA1NSEC3SHA1, 1024},
		{RSASHA256, 1024},
		{RSASHA512, 1024},
		{ECDSAP256SHA256, 256},
		{ECDSAP384SHA384, 384},
		{ED25519, 256},
	}
}

// signAndVerifyWithImportedKey proves the imported private key and the DNSKEY
// are the same usable key pair: a signature made with the imported key must
// validate under the DNSKEY public key.
func signAndVerifyWithImportedKey(t *testing.T, key *DNSKEY, imported crypto.PrivateKey) {
	t.Helper()
	soa := getSoa()
	sig := new(RRSIG)
	sig.Hdr = RR_Header{"miek.nl.", TypeRRSIG, ClassINET, 14400, 0}
	sig.TypeCovered = TypeSOA
	sig.Labels = 2
	sig.Expiration = 1296534305
	sig.Inception = 1293942305
	sig.OrigTtl = soa.Hdr.Ttl
	sig.KeyTag = key.KeyTag()
	sig.SignerName = key.Hdr.Name
	sig.Algorithm = key.Algorithm

	signer, ok := imported.(crypto.Signer)
	if !ok {
		t.Fatalf("imported key %T is not a crypto.Signer", imported)
	}
	if err := sig.Sign(signer, []RR{soa}); err != nil {
		t.Fatalf("imported key failed to sign: %v", err)
	}
	if err := sig.Verify(key, []RR{soa}); err != nil {
		t.Fatalf("signature from imported key does not verify against DNSKEY: %v", err)
	}
}

// TestReadPrivateKeyPairingAcceptsMatchingMaterial checks that a legitimate
// import keeps working for every supported algorithm and that the imported key
// retains the original signing semantics.
func TestReadPrivateKeyPairingAcceptsMatchingMaterial(t *testing.T) {
	for _, algo := range pairingAlgorithms() {
		mat := newKeyMaterial(t, algo.algorithm, algo.bits)
		before := mat.key.String()

		imported, err := mat.key.NewPrivateKey(mat.text)
		if err != nil {
			t.Fatalf("[%s] matching material rejected: %v", AlgorithmToString[algo.algorithm], err)
		}
		if mat.key.String() != before {
			t.Errorf("[%s] DNSKEY record changed during import", AlgorithmToString[algo.algorithm])
		}
		signAndVerifyWithImportedKey(t, mat.key, imported)
	}
}

// TestReadPrivateKeyPairingRejectsForeignMaterial checks that private material
// belonging to a different key of the same algorithm is refused for every
// supported algorithm.
func TestReadPrivateKeyPairingRejectsForeignMaterial(t *testing.T) {
	for _, algo := range pairingAlgorithms() {
		mat := newKeyMaterial(t, algo.algorithm, algo.bits)
		foreign := newKeyMaterial(t, algo.algorithm, algo.bits)
		before := mat.key.String()

		imported, err := mat.key.NewPrivateKey(foreign.text)
		if err == nil {
			t.Errorf("[%s] foreign private material was accepted", AlgorithmToString[algo.algorithm])
			signAndVerifyWithImportedKey(t, mat.key, imported)
			t.Fatalf("[%s] imported foreign key produced a verifiable signature", AlgorithmToString[algo.algorithm])
		}
		if imported != nil {
			t.Errorf("[%s] expected nil key on mismatch, got %T", AlgorithmToString[algo.algorithm], imported)
		}
		if mat.key.String() != before {
			t.Errorf("[%s] DNSKEY record changed after failed import", AlgorithmToString[algo.algorithm])
		}
	}
}

// TestReadPrivateKeyPairingRejectsAlgorithmMismatch checks that the algorithm
// declared by the private key material and the DNSKEY algorithm jointly decide
// acceptance: a declaration mismatch is refused even when the raw parameters
// would otherwise be usable.
func TestReadPrivateKeyPairingRejectsAlgorithmMismatch(t *testing.T) {
	cases := []struct {
		name      string
		dnskeyAlg uint8
		fileAlg   uint8
	}{
		{"rsa-file-vs-ecdsa-dnskey", ECDSAP256SHA256, RSASHA256},
		{"ecdsa-file-vs-rsa-dnskey", RSASHA256, ECDSAP256SHA256},
		{"ed25519-file-vs-rsa-dnskey", RSASHA256, ED25519},
		{"p384-file-vs-p256-dnskey", ECDSAP256SHA256, ECDSAP384SHA384},
		{"p256-file-vs-p384-dnskey", ECDSAP384SHA384, ECDSAP256SHA256},
		{"rsa256-file-vs-rsa512-dnskey", RSASHA512, RSASHA256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dnskeyMat := newKeyMaterial(t, tc.dnskeyAlg, dnskeyBits(tc.dnskeyAlg))
			fileMat := newKeyMaterial(t, tc.fileAlg, dnskeyBits(tc.fileAlg))
			before := dnskeyMat.key.String()

			imported, err := dnskeyMat.key.NewPrivateKey(fileMat.text)
			if err == nil {
				t.Fatalf("algorithm mismatch (file %s, DNSKEY %s) was accepted",
					AlgorithmToString[tc.fileAlg], AlgorithmToString[tc.dnskeyAlg])
			}
			if !errors.Is(err, ErrKeyAlg) {
				t.Errorf("expected ErrKeyAlg, got %v", err)
			}
			if imported != nil {
				t.Errorf("expected nil key on algorithm mismatch, got %T", imported)
			}
			if dnskeyMat.key.String() != before {
				t.Error("DNSKEY record changed after failed import")
			}
		})
	}
}

func dnskeyBits(algorithm uint8) int {
	switch algorithm {
	case ED25519, ECDSAP256SHA256:
		return 256
	case ECDSAP384SHA384:
		return 384
	default:
		return 1024
	}
}

// removePrivateKeyField drops the line carrying the private scalar/seed so the
// material no longer contains complete private parameters.
func removePrivateKeyField(t *testing.T, s string) string {
	t.Helper()
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "PrivateKey:") {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// TestReadPrivateKeyPairingRejectsIncompleteMaterial checks that material with
// the private scalar/seed removed is rejected for the key formats that carry
// it in a PrivateKey field. RSA completeness is covered separately by
// TestReadPrivateKeyRSAIncompleteFields.
func TestReadPrivateKeyPairingRejectsIncompleteMaterial(t *testing.T) {
	for _, algo := range pairingAlgorithms() {
		switch algo.algorithm {
		case RSASHA1, RSASHA1NSEC3SHA1, RSASHA256, RSASHA512:
			continue
		}
		mat := newKeyMaterial(t, algo.algorithm, algo.bits)
		incomplete := removePrivateKeyField(t, mat.text)
		before := mat.key.String()

		imported, err := mat.key.NewPrivateKey(incomplete)
		if err == nil {
			t.Errorf("[%s] incomplete private material was accepted", AlgorithmToString[algo.algorithm])
		}
		if imported != nil {
			t.Errorf("[%s] expected nil key for incomplete material, got %T",
				AlgorithmToString[algo.algorithm], imported)
		}
		if mat.key.String() != before {
			t.Errorf("[%s] DNSKEY record changed after failed import", AlgorithmToString[algo.algorithm])
		}
	}
}

// TestReadPrivateKeyRSAIncompleteFields checks that each required RSA field is
// mandatory: material missing any of them is rejected before a signer is
// returned.
func TestReadPrivateKeyRSAIncompleteFields(t *testing.T) {
	mat := newKeyMaterial(t, RSASHA256, 1024)
	required := []string{
		"Modulus:",
		"PublicExponent:",
		"PrivateExponent:",
		"Prime1:",
		"Prime2:",
	}
	for _, prefix := range required {
		t.Run(prefix, func(t *testing.T) {
			var b strings.Builder
			for _, line := range strings.Split(mat.text, "\n") {
				if strings.HasPrefix(line, prefix) {
					continue
				}
				b.WriteString(line)
				b.WriteByte('\n')
			}
			if _, err := mat.key.NewPrivateKey(b.String()); err == nil {
				t.Errorf("RSA material without %q was accepted", prefix)
			}
		})
	}
}

// TestReadPrivateKeyPairingRejectsRSABadExponent checks that an RSA private
// exponent which does not correspond to the published modulus is rejected
// even though modulus and public exponent still match the DNSKEY.
func TestReadPrivateKeyPairingRejectsRSABadExponent(t *testing.T) {
	mat := newKeyMaterial(t, RSASHA256, 1024)
	rsaPriv := mat.priv.(*rsa.PrivateKey)

	bad := new(rsa.PrivateKey)
	bad.PublicKey = rsaPriv.PublicKey
	bad.D = new(big.Int).Add(rsaPriv.D, big.NewInt(1))
	bad.Primes = []*big.Int{new(big.Int).Set(rsaPriv.Primes[0]), new(big.Int).Set(rsaPriv.Primes[1])}

	text := mat.key.PrivateKeyString(bad)
	if text == "" {
		t.Fatal("failed to serialize tampered RSA key")
	}
	if imported, err := mat.key.NewPrivateKey(text); err == nil {
		t.Fatalf("RSA key with inconsistent private exponent was accepted: %T", imported)
	}
}

// TestReadPrivateKeyPairingRejectsECDSABadScalar checks that an in-range ECDSA
// scalar whose derived public point differs from the DNSKEY is rejected; the
// range check itself (d <= 0 or d >= N) is exercised separately by the reader
// tests.
func TestReadPrivateKeyPairingRejectsECDSABadScalar(t *testing.T) {
	for _, algo := range []struct {
		algorithm uint8
		bits      int
	}{
		{ECDSAP256SHA256, 256},
		{ECDSAP384SHA384, 384},
	} {
		mat := newKeyMaterial(t, algo.algorithm, algo.bits)
		ecPriv := mat.priv.(*ecdsa.PrivateKey)

		bad := new(ecdsa.PrivateKey)
		bad.PublicKey = ecPriv.PublicKey
		// Pick a scalar that is valid (1 <= d < N) but different from the
		// real one, so the derived public point no longer matches the DNSKEY.
		nMinusOne := new(big.Int).Sub(ecPriv.Curve.Params().N, big.NewInt(1))
		if ecPriv.D.Cmp(nMinusOne) == 0 {
			bad.D = new(big.Int).Sub(ecPriv.D, big.NewInt(1))
		} else {
			bad.D = nMinusOne
		}
		if bad.D.Sign() <= 0 || bad.D.Cmp(ecPriv.Curve.Params().N) >= 0 || bad.D.Cmp(ecPriv.D) == 0 {
			t.Fatal("test setup failed to build a different in-range scalar")
		}
		if imported, err := mat.key.NewPrivateKey(mat.key.PrivateKeyString(bad)); err == nil {
			t.Fatalf("[%s] ECDSA key with mismatched scalar was accepted: %T",
				AlgorithmToString[algo.algorithm], imported)
		}
	}
}

// TestReadPrivateKeyPairingRejectsECDSAOutOfRangeScalar feeds a raw scalar
// equal to the curve order (d == N), which must be rejected before the public
// point is re-derived.
func TestReadPrivateKeyPairingRejectsECDSAOutOfRangeScalar(t *testing.T) {
	for _, algo := range []struct {
		algorithm uint8
		bits      int
		intlen    int
	}{
		{ECDSAP256SHA256, 256, 32},
		{ECDSAP384SHA384, 384, 48},
	} {
		mat := newKeyMaterial(t, algo.algorithm, algo.bits)
		curve := mat.priv.(*ecdsa.PrivateKey).Curve
		text := "Private-key-format: v1.3\n" +
			"Algorithm: " + strconv.Itoa(int(algo.algorithm)) + " (" +
			AlgorithmToString[algo.algorithm] + ")\n" +
			"PrivateKey: " + toBase64(intToBytes(curve.Params().N, algo.intlen)) + "\n"

		if p, err := mat.key.NewPrivateKey(text); err == nil {
			t.Fatalf("[%s] scalar equal to the curve order was accepted: %T",
				AlgorithmToString[algo.algorithm], p)
		}
	}
}

// TestReadPrivateKeyPairingRejectsED25519BadSeed checks that a different
// Ed25519 seed (and therefore a different embedded public key) is rejected.
func TestReadPrivateKeyPairingRejectsED25519BadSeed(t *testing.T) {
	mat := newKeyMaterial(t, ED25519, 256)
	_, foreignPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if imported, err := mat.key.NewPrivateKey(mat.key.PrivateKeyString(foreignPriv)); err == nil {
		t.Fatalf("Ed25519 key with foreign seed was accepted: %T", imported)
	}
}

// TestReadPrivateKeyPairingLeavesCallerMaterialUntouched makes sure a failed
// import never mutates the DNSKEY record and that the original private key
// remains usable afterwards.
func TestReadPrivateKeyPairingLeavesCallerMaterialUntouched(t *testing.T) {
	mat := newKeyMaterial(t, RSASHA256, 1024)
	foreign := newKeyMaterial(t, RSASHA256, 1024)
	before := *mat.key

	if _, err := mat.key.NewPrivateKey(foreign.text); err == nil {
		t.Fatal("foreign material was accepted")
	}
	if !reflect.DeepEqual(before, *mat.key) {
		t.Fatal("DNSKEY record was modified by the failed import")
	}

	// The original, matching material must still import and sign correctly.
	imported, err := mat.key.NewPrivateKey(mat.text)
	if err != nil {
		t.Fatalf("original material no longer imports after a failed attempt: %v", err)
	}
	signAndVerifyWithImportedKey(t, mat.key, imported)
}

// TestReadPrivateKeyPairingV12Format checks that the older BIND
// Private-key-format v1.2 obeys the same pairing contract as v1.3.
func TestReadPrivateKeyPairingV12Format(t *testing.T) {
	mat := newKeyMaterial(t, ECDSAP256SHA256, 256)
	v12 := strings.Replace(mat.text, "Private-key-format: v1.3\n", "Private-key-format: v1.2\n", 1)
	if v12 == mat.text {
		t.Fatal("test setup failed to rewrite the private key format header")
	}

	imported, err := mat.key.NewPrivateKey(v12)
	if err != nil {
		t.Fatalf("v1.2 matching material rejected: %v", err)
	}
	signAndVerifyWithImportedKey(t, mat.key, imported)

	foreign := newKeyMaterial(t, ECDSAP256SHA256, 256)
	foreignV12 := strings.Replace(foreign.text, "Private-key-format: v1.3\n", "Private-key-format: v1.2\n", 1)
	if p, err := mat.key.NewPrivateKey(foreignV12); err == nil {
		t.Fatalf("v1.2 foreign material accepted: %T", p)
	}
}

// TestReadPrivateKeyPairingRejectsBadFormat checks malformed or unsupported
// private key headers fail before any key pairing can be attempted.
func TestReadPrivateKeyPairingRejectsBadFormat(t *testing.T) {
	mat := newKeyMaterial(t, RSASHA256, 1024)
	cases := map[string]string{
		"unsupported version": strings.Replace(mat.text,
			"Private-key-format: v1.3\n", "Private-key-format: v9.9\n", 1),
		"missing header": strings.Replace(mat.text,
			"Private-key-format: v1.3\n", "", 1),
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if p, err := mat.key.NewPrivateKey(text); err == nil {
				t.Errorf("bad format accepted: %T", p)
			}
		})
	}
}
