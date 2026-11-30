package dns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"
)

// newTestCertificate creates a self-signed certificate with a distinct serial
// number and subject, so the old and the new certificate of a rollover have
// genuinely different association data under every selector.
func newTestCertificate(t *testing.T, serial int64, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

// mustTLSA builds a TLSA record for cert with the given usage, selector and
// matching type, panicking on error. It uses the library's own Sign, so the
// record's association data is by construction the correct value.
func mustTLSA(t *testing.T, usage, selector, matchingType int, cert *x509.Certificate) *TLSA {
	t.Helper()
	rr := new(TLSA)
	rr.Hdr = RR_Header{Name: "_443._tcp.example.org.", Rrtype: TypeTLSA, Class: ClassINET}
	if err := rr.Sign(usage, selector, matchingType, cert); err != nil {
		t.Fatalf("sign TLSA: %v", err)
	}
	return rr
}

// TestTLSAMatchSingleRecord verifies the single-record [TLSA.Match] entry
// point: it reports a match, carries the declared fields, and does not change
// the existing [TLSA.Verify] contract.
func TestTLSAMatchSingleRecord(t *testing.T) {
	cert := newTestCertificate(t, 1, "old.example.org")
	rr := mustTLSA(t, int(TLSAUsageDANEEE), int(TLSASelectorFullCertificate), int(TLSAMatchingTypeSHA256), cert)

	a := rr.Match(cert)
	if !a.Matched() {
		t.Fatalf("expected a match, got %v (%s)", a.Reason, a.Reason)
	}
	if a.Record != rr {
		t.Error("association must point at the input record")
	}
	if a.Certificate != cert {
		t.Error("association must point at the input certificate")
	}
	if a.Usage != TLSAUsageDANEEE || a.Selector != TLSASelectorFullCertificate || a.MatchingType != TLSAMatchingTypeSHA256 {
		t.Errorf("association did not carry declared fields: %+v", a)
	}
	want := sha256.Sum256(cert.Raw)
	if a.Computed != hex.EncodeToString(want[:]) {
		t.Errorf("computed association data = %q, want %q", a.Computed, hex.EncodeToString(want[:]))
	}
	if a.CertificateIndex != -1 {
		t.Errorf("single-record match must report index -1, got %d", a.CertificateIndex)
	}

	// The original entry point must retain its exact-string semantics.
	if err := rr.Verify(cert); err != nil {
		t.Errorf("Verify must still accept the certificate: %v", err)
	}
	other := newTestCertificate(t, 2, "other.example.org")
	if err := rr.Verify(other); err != ErrSig {
		t.Errorf("Verify must still return ErrSig for a non-matching certificate, got %v", err)
	}
	if a := rr.Match(other); a.Reason != TLSAMatchMismatch || a.Matched() {
		t.Errorf("expected mismatch for a different certificate, got %v", a.Reason)
	}
}

// TestTLSAMatchSelectorsStayDistinct verifies that complete-certificate and
// public-key associations are reported with their own declared selector and
// matching type, and that they match independently.
func TestTLSAMatchSelectorsStayDistinct(t *testing.T) {
	cert := newTestCertificate(t, 3, "selector.example.org")
	full := mustTLSA(t, int(TLSAUsageDANEEE), int(TLSASelectorFullCertificate), int(TLSAMatchingTypeFull), cert)
	spki := mustTLSA(t, int(TLSAUsageDANEEE), int(TLSASelectorSubjectPublicKeyInfo), int(TLSAMatchingTypeSHA512), cert)

	cases := []struct {
		name     string
		rr       *TLSA
		selector uint8
		matching uint8
		want     string
	}{
		{"full", full, TLSASelectorFullCertificate, TLSAMatchingTypeFull, hex.EncodeToString(cert.Raw)},
		{"spki", spki, TLSASelectorSubjectPublicKeyInfo, TLSAMatchingTypeSHA512, func() string {
			h := sha512.Sum512(cert.RawSubjectPublicKeyInfo)
			return hex.EncodeToString(h[:])
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.rr.Match(cert)
			if !a.Matched() {
				t.Fatalf("expected match, got %v", a.Reason)
			}
			if a.Selector != tc.selector {
				t.Errorf("selector = %d, want %d", a.Selector, tc.selector)
			}
			if a.MatchingType != tc.matching {
				t.Errorf("matching type = %d, want %d", a.MatchingType, tc.matching)
			}
			if a.Computed != tc.want {
				t.Errorf("computed = %q, want %q", a.Computed, tc.want)
			}
		})
	}
	if full.Certificate == spki.Certificate {
		t.Error("full-certificate and public-key association data must differ")
	}
}

// TestTLSAMatchRollover is the central scenario: an RRset carries records for
// the old and the new certificate, and each certificate must be attributed
// its own TLSA sources while the other records are reported as mismatches.
func TestTLSAMatchRollover(t *testing.T) {
	oldCert := newTestCertificate(t, 10, "old.example.org")
	newCert := newTestCertificate(t, 11, "new.example.org")

	oldRR := mustTLSA(t, int(TLSAUsageDANEEE), int(TLSASelectorFullCertificate), int(TLSAMatchingTypeSHA256), oldCert)
	newRR := mustTLSA(t, int(TLSAUsageDANEEE), int(TLSASelectorSubjectPublicKeyInfo), int(TLSAMatchingTypeSHA256), newCert)
	records := []*TLSA{oldRR, newRR}
	certs := []*x509.Certificate{oldCert, newCert}

	r := TLSAMatch(records, certs)

	// Both combinations are represented: 2 records x 2 certificates.
	if len(r.Associations) != 4 {
		t.Fatalf("expected 4 associations, got %d", len(r.Associations))
	}
	if len(r.Bad) != 0 {
		t.Fatalf("expected no bad records, got %v", r.Bad)
	}
	if len(r.UnmatchedCertificateIndexes) != 0 {
		t.Fatalf("expected every certificate matched, got unmatched %v", r.UnmatchedCertificateIndexes)
	}

	// Each certificate's own records are attributed to it.
	if got := r.RecordsForCertificateIndex(0); len(got) != 1 || got[0] != oldRR {
		t.Errorf("old certificate should be attributed exactly oldRR, got %v", got)
	}
	if got := r.RecordsForCertificateIndex(1); len(got) != 1 || got[0] != newRR {
		t.Errorf("new certificate should be attributed exactly newRR, got %v", got)
	}

	// The cross combinations must be mismatches, not silent omissions.
	for _, a := range r.Associations {
		wantMatch := (a.Record == oldRR && a.Certificate == oldCert) || (a.Record == newRR && a.Certificate == newCert)
		if wantMatch && !a.Matched() {
			t.Errorf("expected match for %s/%s, got %v", a.Record.Hdr.Name, a.Certificate.Subject.CommonName, a.Reason)
		}
		if !wantMatch && a.Reason != TLSAMatchMismatch {
			t.Errorf("expected mismatch for %s/%s, got %v", a.Record.Hdr.Name, a.Certificate.Subject.CommonName, a.Reason)
		}
	}

	if matches := r.Matches(); len(matches) != 2 {
		t.Errorf("expected 2 matches, got %d", len(matches))
	}

	// A record's own computed basis is recorded per association, so the
	// match source is traceable.
	a := r.Associations[0]
	if a.Record != oldRR || a.Certificate != oldCert || a.CertificateIndex != 0 {
		t.Fatalf("first association is not old/old: %+v", a)
	}
	if a.Computed != oldRR.Certificate {
		t.Errorf("computed association data must equal the record's, got %q", a.Computed)
	}
}

// TestTLSAMatchMixedRecords verifies that uninterpretable records are reported
// in Bad without preventing the remaining records from being matched.
func TestTLSAMatchMixedRecords(t *testing.T) {
	cert := newTestCertificate(t, 20, "mixed.example.org")
	good := mustTLSA(t, int(TLSAUsageDANEEE), int(TLSASelectorFullCertificate), int(TLSAMatchingTypeSHA256), cert)

	badSelector := *good
	badSelector.Selector = 9
	badMatching := *good
	badMatching.MatchingType = 9
	badData := *good
	badData.Certificate = "zz-not-hex"

	records := []*TLSA{nil, good, &badSelector, &badMatching, &badData}
	r := TLSAMatch(records, []*x509.Certificate{cert})

	if len(r.Bad) != 4 {
		t.Fatalf("expected 4 bad records (nil, selector, matching, data), got %d: %v", len(r.Bad), r.Bad)
	}
	reasons := map[TLSAMatchReason]bool{}
	for _, b := range r.Bad {
		reasons[b.Reason] = true
	}
	for _, want := range []TLSAMatchReason{TLSAMatchNilRecord, TLSAMatchUnsupportedSelector, TLSAMatchUnsupportedMatchingType, TLSAMatchBadData} {
		if !reasons[want] {
			t.Errorf("expected a bad record with reason %v", want)
		}
	}
	if len(r.Associations) != 1 {
		t.Fatalf("expected only the good record to be compared, got %d associations", len(r.Associations))
	}
	a := r.Associations[0]
	if a.Record != good || !a.Matched() {
		t.Errorf("good record must still match despite bad siblings: %v", a.Reason)
	}
	if len(r.UnmatchedCertificateIndexes) != 0 {
		t.Errorf("certificate matched by the good record must not be listed unmatched: %v", r.UnmatchedCertificateIndexes)
	}

	// Bad entries name the offending record where one exists.
	for _, b := range r.Bad {
		if b.Reason == TLSAMatchNilRecord {
			continue
		}
		if b.Record == nil || !strings.Contains(b.Error(), b.Record.Hdr.Name) {
			t.Errorf("bad entry must name its record: %v", b)
		}
	}
}

// TestTLSAMatchNilCertificate verifies that a nil certificate is reported as
// undecidable rather than as a mismatch.
func TestTLSAMatchNilCertificate(t *testing.T) {
	cert := newTestCertificate(t, 30, "nil.example.org")
	rr := mustTLSA(t, int(TLSAUsageDANEEE), int(TLSASelectorFullCertificate), int(TLSAMatchingTypeSHA256), cert)

	a := rr.Match(nil)
	if a.Reason != TLSAMatchNilCertificate || a.Matched() {
		t.Fatalf("expected nil-certificate reason, got %v", a.Reason)
	}
	if a.Computed != "" {
		t.Errorf("no association data should be computed for a nil certificate, got %q", a.Computed)
	}

	r := TLSAMatch([]*TLSA{rr}, []*x509.Certificate{nil})
	if len(r.Associations) != 1 || r.Associations[0].Reason != TLSAMatchNilCertificate {
		t.Fatalf("expected one nil-certificate association, got %v", r.Associations)
	}
	if len(r.UnmatchedCertificateIndexes) != 1 || r.UnmatchedCertificateIndexes[0] != 0 {
		t.Errorf("nil certificate must be listed unmatched, got %v", r.UnmatchedCertificateIndexes)
	}
}

// TestTLSAMatchNilRecord verifies the nil-record handling of both entry points.
func TestTLSAMatchNilRecord(t *testing.T) {
	var rr *TLSA
	a := rr.Match(nil)
	if a.Reason != TLSAMatchNilRecord {
		t.Fatalf("expected nil-record reason, got %v", a.Reason)
	}
	r := TLSAMatch([]*TLSA{nil}, nil)
	if len(r.Bad) != 1 || r.Bad[0].Reason != TLSAMatchNilRecord {
		t.Fatalf("expected one nil-record bad entry, got %v", r.Bad)
	}
	if len(r.Associations) != 0 {
		t.Errorf("nil record must not produce associations, got %d", len(r.Associations))
	}
}

// TestTLSAMatchHexCaseInsensitive verifies that association data compares by
// value, not by hex digit case, matching how records are written in zone
// files.
func TestTLSAMatchHexCaseInsensitive(t *testing.T) {
	cert := newTestCertificate(t, 40, "case.example.org")
	rr := mustTLSA(t, int(TLSAUsageDANEEE), int(TLSASelectorFullCertificate), int(TLSAMatchingTypeSHA256), cert)
	upper := *rr
	upper.Certificate = strings.ToUpper(rr.Certificate)

	if a := upper.Match(cert); !a.Matched() {
		t.Errorf("uppercase association data must match, got %v", a.Reason)
	}
	// Verify uses an exact string comparison and is left unchanged.
	if err := upper.Verify(cert); err != ErrSig {
		t.Errorf("Verify is documented as exact-string; got %v", err)
	}
}

// TestTLSAMatchNoCertificates verifies that matching records against an empty
// certificate set yields no associations or bad entries.
func TestTLSAMatchNoCertificates(t *testing.T) {
	cert := newTestCertificate(t, 50, "none.example.org")
	rr := mustTLSA(t, int(TLSAUsageDANEEE), int(TLSASelectorFullCertificate), int(TLSAMatchingTypeSHA256), cert)

	r := TLSAMatch([]*TLSA{rr}, nil)
	if len(r.Associations) != 0 || len(r.Bad) != 0 || len(r.UnmatchedCertificateIndexes) != 0 {
		t.Fatalf("expected empty report, got %+v", r)
	}
	if got := r.RecordsForCertificateIndex(0); got != nil {
		t.Errorf("expected nil records for absent certificate, got %v", got)
	}
}

// TestTLSAMatchInputsUnmodified verifies that neither records nor certificates
// are modified by matching.
func TestTLSAMatchInputsUnmodified(t *testing.T) {
	oldCert := newTestCertificate(t, 60, "untouched-old.example.org")
	newCert := newTestCertificate(t, 61, "untouched-new.example.org")
	oldRR := mustTLSA(t, int(TLSAUsageDANEEE), int(TLSASelectorFullCertificate), int(TLSAMatchingTypeSHA256), oldCert)
	newRR := mustTLSA(t, int(TLSAUsageDANEEE), int(TLSASelectorSubjectPublicKeyInfo), int(TLSAMatchingTypeSHA512), newCert)

	oldCertCopy := *oldCert
	newCertCopy := *newCert
	oldRRCopy := *oldRR
	newRRCopy := *newRR

	TLSAMatch([]*TLSA{oldRR, newRR}, []*x509.Certificate{oldCert, newCert})
	if oldRR.Hdr != oldRRCopy.Hdr || oldRR.Usage != oldRRCopy.Usage || oldRR.Selector != oldRRCopy.Selector ||
		oldRR.MatchingType != oldRRCopy.MatchingType || oldRR.Certificate != oldRRCopy.Certificate {
		t.Error("old record was modified")
	}
	if newRR.Hdr != newRRCopy.Hdr || newRR.Usage != newRRCopy.Usage || newRR.Selector != newRRCopy.Selector ||
		newRR.MatchingType != newRRCopy.MatchingType || newRR.Certificate != newRRCopy.Certificate {
		t.Error("new record was modified")
	}
	if oldCert.SerialNumber.Cmp(oldCertCopy.SerialNumber) != 0 || string(oldCert.Raw) != string(oldCertCopy.Raw) {
		t.Error("old certificate was modified")
	}
	if newCert.SerialNumber.Cmp(newCertCopy.SerialNumber) != 0 || string(newCert.Raw) != string(newCertCopy.Raw) {
		t.Error("new certificate was modified")
	}
}

// TestTLSAMatchReasonStrings verifies every reason renders a description.
func TestTLSAMatchReasonStrings(t *testing.T) {
	for _, r := range []TLSAMatchReason{
		TLSAMatchNone, TLSAMatchAssociationData, TLSAMatchMismatch, TLSAMatchUnsupportedSelector,
		TLSAMatchUnsupportedMatchingType, TLSAMatchBadData, TLSAMatchNilCertificate, TLSAMatchNilRecord,
	} {
		if s := r.String(); s == "" || s == "unknown TLSA match reason" {
			t.Errorf("reason %d has no description", r)
		}
	}
	if TLSAMatchReason(200).String() != "unknown TLSA match reason" {
		t.Error("out-of-range reason must report unknown")
	}
}

// TestTLSAMatchZeroValue verifies that a zero-value association never claims a
// match, so a partially populated struct cannot be mistaken for agreement.
func TestTLSAMatchZeroValue(t *testing.T) {
	var a TLSAAssociation
	if a.Matched() {
		t.Error("zero-value association must not report a match")
	}
	if a.Reason != TLSAMatchNone {
		t.Errorf("zero value reason = %v, want TLSAMatchNone", a.Reason)
	}
}
