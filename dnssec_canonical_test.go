package dns

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

// Integration tests for RFC 4034 Section 6 canonical form in DNSSEC
// RRset signing. An RRSIG authenticates the canonical representation of
// an RRset, not a particular presentation of it: record order, cache TTLs
// and domain-name case on the wire (or in a cache) must not produce a
// different cryptographic identity, while any change to the signed
// content itself must still be rejected. Canonicalization must only touch
// the representation that participates in authentication; the caller's
// records, their order and their rdata semantics stay intact.

// testCanonicalKey generates an Ed25519 zone key for signing tests.
// Ed25519 signatures are deterministic, which lets the tests assert that
// equivalent presentations yield byte-identical signatures.
func testCanonicalKey(t *testing.T, name string) (*DNSKEY, crypto.Signer) {
	t.Helper()
	key := new(DNSKEY)
	key.Hdr.Rrtype = TypeDNSKEY
	key.Hdr.Name = name
	key.Hdr.Class = ClassINET
	key.Hdr.Ttl = 3600
	key.Flags = 256 // ZSK
	key.Protocol = 3
	key.Algorithm = ED25519
	priv, err := key.Generate(256)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	return key, priv.(crypto.Signer)
}

// testCanonicalRRSIG returns an RRSIG template with a fixed validity
// period, ready to be filled in by Sign.
func testCanonicalRRSIG(key *DNSKEY) *RRSIG {
	inception, _ := StringToTime("20150729220000")
	expiration, _ := StringToTime("20150819220000")
	return &RRSIG{
		KeyTag:     key.KeyTag(),
		SignerName: key.Hdr.Name,
		Algorithm:  key.Algorithm,
		Inception:  inception,
		Expiration: expiration,
	}
}

func mustParseRRs(t *testing.T, rrs ...string) []RR {
	t.Helper()
	out := make([]RR, len(rrs))
	for i, s := range rrs {
		rr, err := NewRR(s)
		if err != nil {
			t.Fatalf("failed to parse %q: %v", s, err)
		}
		out[i] = rr
	}
	return out
}

func mustSign(t *testing.T, key *DNSKEY, priv crypto.Signer, rrset []RR) *RRSIG {
	t.Helper()
	sig := testCanonicalRRSIG(key)
	if err := sig.Sign(priv, rrset); err != nil {
		t.Fatalf("failed to sign RRset: %v", err)
	}
	return sig
}

// The published RFC 8080 signature must validate every equivalent
// presentation of the signed RRset and reject any real content change.
func TestRRSIGVerifyCanonicalEquivalentPresentations(t *testing.T) {
	// RFC 8080, Section 6.1: public key and published RRSIG.
	rrDNSKEY, err := NewRR(`example.com. 3600 IN DNSKEY 257 3 15 (
	             l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4= )`)
	if err != nil {
		t.Fatal(err)
	}
	rrRRSIG, err := NewRR(`example.com. 3600 IN RRSIG MX 15 2 3600 (
	             1440021600 1438207200 3613 example.com. (
	             oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3f
	             x8A4M3e23mRZ9VrbpMngwcrqNAg== ) )`)
	if err != nil {
		t.Fatal(err)
	}
	key := rrDNSKEY.(*DNSKEY)
	sig := rrRRSIG.(*RRSIG)

	// Equivalent presentations of the signed RRset: the cache TTL and
	// the case of domain names (owner and domain-name rdata) are not
	// part of the authenticated identity (RFC 4034, 6.2).
	equivalent := []string{
		"example.com. 3600 IN MX 10 mail.example.com.", // as published
		"example.com. 300 IN MX 10 mail.example.com.",  // cache TTL differs
		"example.com. 0 IN MX 10 mail.example.com.",    // TTL expired in cache
		"EXAMPLE.COM. 3600 IN MX 10 MAIL.EXAMPLE.COM.", // case differs
		"Example.Com. 60 IN MX 10 Mail.Example.Com.",   // both differ
	}
	for _, s := range equivalent {
		rr, err := NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := sig.Verify(key, []RR{rr}); err != nil {
			t.Errorf("equivalent presentation %q did not verify: %v", s, err)
		}
	}

	// Presentations that truly change the signed content must be
	// rejected, even though they parse as perfectly legal records.
	changed := []string{
		"example.com. 3600 IN MX 11 mail.example.com.",  // preference changed
		"example.com. 3600 IN MX 10 mail2.example.com.", // exchange changed
		"example.com. 3600 IN MX 10 mail.example.org.",  // exchange changed
		"other.com.   3600 IN MX 10 mail.example.com.",  // owner changed
		"example.com. 3600 IN A 192.0.2.1",              // type changed
	}
	for _, s := range changed {
		rr, err := NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := sig.Verify(key, []RR{rr}); err == nil {
			t.Errorf("modified content %q verified against the published signature", s)
		}
	}
}

// Equivalent presentations of an RRset must produce one and the same
// cryptographic identity: byte-identical signatures (Ed25519 is
// deterministic) that cross-verify against every presentation.
func TestRRSIGSignCanonicalIdentity(t *testing.T) {
	key, priv := testCanonicalKey(t, "example.com.")

	base := []string{
		"example.com. 3600 IN MX 10 mail.example.com.",
		"example.com. 3600 IN MX 20 backup.example.com.",
	}
	equivalents := [][]string{
		base,
		{base[1], base[0]}, // records reordered
		{ // cache TTL and domain-name case differ
			"EXAMPLE.COM. 300 IN MX 20 BACKUP.EXAMPLE.COM.",
			"EXAMPLE.COM. 300 IN MX 10 MAIL.EXAMPLE.COM.",
		},
		{base[0], base[1], base[0]}, // duplicate record, same set
	}

	sigs := make([]*RRSIG, len(equivalents))
	for i, repr := range equivalents {
		rrset := mustParseRRs(t, repr...)
		// The original TTL is part of the signed identity; pin it so
		// that only the presentation (record TTLs, order, case) varies.
		sig := testCanonicalRRSIG(key)
		sig.OrigTtl = 3600
		if err := sig.Sign(priv, rrset); err != nil {
			t.Fatalf("failed to sign presentation %d: %v", i, err)
		}
		sigs[i] = sig
		if i > 0 && sigs[i].Signature != sigs[0].Signature {
			t.Errorf("presentation %d produced a different signature identity\n got: %s\nwant: %s",
				i, sigs[i].Signature, sigs[0].Signature)
		}
	}

	// Every signature must verify against every equivalent presentation.
	for i, sig := range sigs {
		for j, repr := range equivalents {
			rrset := mustParseRRs(t, repr...)
			if err := sig.Verify(key, rrset); err != nil {
				t.Errorf("signature %d did not verify presentation %d: %v", i, j, err)
			}
		}
	}
}

// Inputs that truly change the signed content must be rejected.
func TestRRSIGVerifyRejectsChangedContent(t *testing.T) {
	key, priv := testCanonicalKey(t, "example.com.")

	rrset := mustParseRRs(t,
		"example.com. 3600 IN MX 10 mail.example.com.",
		"example.com. 3600 IN MX 20 backup.example.com.",
	)
	sig := mustSign(t, key, priv, rrset)

	t.Run("RecordRemoved", func(t *testing.T) {
		if err := sig.Verify(key, rrset[:1]); err == nil {
			t.Error("RRset with a record removed verified")
		}
	})
	t.Run("RecordAdded", func(t *testing.T) {
		extended := append(rrset, mustParseRRs(t, "example.com. 3600 IN MX 30 mail3.example.com.")...)
		if err := sig.Verify(key, extended); err == nil {
			t.Error("RRset with a record added verified")
		}
	})
	t.Run("RdataChanged", func(t *testing.T) {
		tampered := mustParseRRs(t,
			"example.com. 3600 IN MX 10 mail.example.com.",
			"example.com. 3600 IN MX 20 evil.example.com.",
		)
		if err := sig.Verify(key, tampered); err == nil {
			t.Error("RRset with tampered rdata verified")
		}
	})
	t.Run("TextRdataCaseChanged", func(t *testing.T) {
		// TXT rdata is a character-string, not a domain name: case is
		// significant and must be authenticated as-is.
		txt := mustParseRRs(t, `example.com. 3600 IN TXT "Some Mixed Case"`)
		txtSig := mustSign(t, key, priv, txt)
		upper := mustParseRRs(t, `example.com. 3600 IN TXT "SOME MIXED CASE"`)
		if err := txtSig.Verify(key, upper); err == nil {
			t.Error("TXT record with changed case verified; character-string semantics lost")
		}
		if err := txtSig.Verify(key, mustParseRRs(t, `example.com. 3600 IN TXT "Some Mixed Case"`)); err != nil {
			t.Errorf("identical TXT record did not verify: %v", err)
		}
	})
}

// Canonicalization must only affect the representation that participates
// in authentication. The caller's records, their order, TTLs and case
// must be left untouched by Sign and Verify.
func TestRRSIGSignVerifyPreservesCallerRRset(t *testing.T) {
	key, priv := testCanonicalKey(t, "example.com.")

	rrset := mustParseRRs(t,
		"Example.COM. 3600 IN MX 20 Backup.Example.Com.",
		"Example.COM. 3600 IN MX 10 Mail.Example.Com.",
		`Example.COM. 3600 IN TXT "Keep This Exact Case"`,
	)
	// Mixed types are not a single RRset; sign and verify per type.
	byType := map[uint16][]RR{}
	for _, rr := range rrset {
		h := rr.Header()
		byType[h.Rrtype] = append(byType[h.Rrtype], rr)
	}
	before := make([]string, len(rrset))
	for i, rr := range rrset {
		before[i] = rr.String()
	}

	for _, set := range byType {
		sig := mustSign(t, key, priv, set)
		if err := sig.Verify(key, set); err != nil {
			t.Fatalf("failed to verify: %v", err)
		}
	}

	for i, rr := range rrset {
		if rr.String() != before[i] {
			t.Errorf("record %d mutated by signing/verification:\n got: %s\nwant: %s", i, rr.String(), before[i])
		}
	}
}

// Domain-name rdata and character-string rdata keep their respective
// semantics under canonicalization: the former is case-insensitive for
// authentication, the latter is authenticated verbatim.
func TestRRSIGCanonicalRdataSemantics(t *testing.T) {
	key, priv := testCanonicalKey(t, "example.com.")

	// Domain-name rdata: case differences must not change the
	// authentication conclusion (RFC 4034, 6.2 (3)).
	domainNameRecords := []struct{ mixed, lower string }{
		{"Example.COM. 3600 IN MX 10 Mail.Example.Com.", "example.com. 3600 IN MX 10 mail.example.com."},
		{"WWW.Example.Com. 3600 IN CNAME Web.EXAMPLE.com.", "www.example.com. 3600 IN CNAME web.example.com."},
		{"_SIP._TCP.Example.Com. 3600 IN SRV 0 5 5060 SIP.Example.Com.", "_sip._tcp.example.com. 3600 IN SRV 0 5 5060 sip.example.com."},
	}
	for _, tc := range domainNameRecords {
		mixed := mustParseRRs(t, tc.mixed)
		before := mixed[0].String()
		sig := mustSign(t, key, priv, mixed)
		if err := sig.Verify(key, mustParseRRs(t, tc.lower)); err != nil {
			t.Errorf("domain-name rdata case change broke verification of %q: %v", tc.mixed, err)
		}
		// The caller's record keeps its original presentation.
		if got := mixed[0].String(); got != before {
			t.Errorf("caller record mutated by signing/verification:\n got: %s\nwant: %s", got, before)
		}
	}

	// Character-string rdata: authenticated verbatim, case changes are
	// content changes.
	txt := mustParseRRs(t, `example.com. 3600 IN TXT "Mixed Case Token"`)
	txtSig := mustSign(t, key, priv, txt)
	if err := txtSig.Verify(key, mustParseRRs(t, `example.com. 3600 IN TXT "mixed case token"`)); err == nil {
		t.Error("TXT record verified under a different case; character-string semantics lost")
	}
}

// The data covered by an RRSIG must be the RFC 4034 Section 6 canonical
// wire format: owner name in lowercase, the RRSIG's original TTL, domain
// names in rdata in lowercase, and RRs sorted by canonical rdata,
// independent of the presentation's record order, TTLs and case.
func TestRawSignatureDataCanonicalWireFormat(t *testing.T) {
	nameWire := func(name string) []byte {
		buf := make([]byte, 256)
		off, err := PackDomainName(strings.ToLower(name), buf, 0, nil, false)
		if err != nil {
			t.Fatalf("failed to pack name %q: %v", name, err)
		}
		return buf[:off]
	}
	rrWire := func(owner []byte, rrtype uint16, origTTL uint32, rdata []byte) []byte {
		var b []byte
		b = append(b, owner...)
		b = binary.BigEndian.AppendUint16(b, rrtype)
		b = binary.BigEndian.AppendUint16(b, ClassINET)
		b = binary.BigEndian.AppendUint32(b, origTTL)
		b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
		return append(b, rdata...)
	}

	t.Run("ARecordsSortedByCanonicalRdata", func(t *testing.T) {
		// Presented out of canonical order, with cache TTLs and case
		// that differ from the signed identity.
		rrset := mustParseRRs(t,
			"WWW.Example.COM. 300 IN A 192.0.2.2",
			"WWW.Example.COM. 60 IN A 192.0.2.1",
		)
		sig := &RRSIG{OrigTtl: 3600, Labels: 3}
		got, err := rawSignatureData(rrset, sig)
		if err != nil {
			t.Fatal(err)
		}
		owner := nameWire("www.example.com.")
		want := append(
			rrWire(owner, TypeA, 3600, net.ParseIP("192.0.2.1").To4()),
			rrWire(owner, TypeA, 3600, net.ParseIP("192.0.2.2").To4())...,
		)
		if !bytes.Equal(got, want) {
			t.Errorf("canonical wire data differs from RFC 4034 Section 6 form\n got: %x\nwant: %x", got, want)
		}

		// Reversing the presentation order must not change the
		// canonical data.
		reversed := mustParseRRs(t,
			"www.example.com. 3600 IN A 192.0.2.1",
			"www.example.com. 3600 IN A 192.0.2.2",
		)
		got2, err := rawSignatureData(reversed, sig)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got2, want) {
			t.Errorf("record order changed the canonical wire data\n got: %x\nwant: %x", got2, want)
		}
	})

	t.Run("DomainNameRdataLowercased", func(t *testing.T) {
		rrset := mustParseRRs(t, "Example.COM. 60 IN MX 10 Mail.Example.Com.")
		sig := &RRSIG{OrigTtl: 3600, Labels: 2}
		got, err := rawSignatureData(rrset, sig)
		if err != nil {
			t.Fatal(err)
		}
		rdata := append(binary.BigEndian.AppendUint16(nil, 10), nameWire("mail.example.com.")...)
		want := rrWire(nameWire("example.com."), TypeMX, 3600, rdata)
		if !bytes.Equal(got, want) {
			t.Errorf("canonical wire data differs from RFC 4034 Section 6 form\n got: %x\nwant: %x", got, want)
		}
	})

	t.Run("CharacterStringRdataVerbatim", func(t *testing.T) {
		rrset := mustParseRRs(t, `Example.COM. 60 IN TXT "Mixed Case Token"`)
		sig := &RRSIG{OrigTtl: 3600, Labels: 2}
		got, err := rawSignatureData(rrset, sig)
		if err != nil {
			t.Fatal(err)
		}
		rdata := append([]byte{byte(len("Mixed Case Token"))}, "Mixed Case Token"...)
		want := rrWire(nameWire("example.com."), TypeTXT, 3600, rdata)
		if !bytes.Equal(got, want) {
			t.Errorf("character-string rdata was canonicalized\n got: %x\nwant: %x", got, want)
		}
	})
}
