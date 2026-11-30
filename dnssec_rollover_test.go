package dns

import (
	"reflect"
	"strings"
	"testing"
)

// rfc6605P256Key is the RFC 6605 section 6.1 example DNSKEY (keytag 55648).
func rfc6605P256Key(t *testing.T) *DNSKEY {
	t.Helper()
	k := testRR(`example.net. 3600 IN DNSKEY 257 3 13 (
		GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb
		krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA== )`).(*DNSKEY)
	if k.KeyTag() != 55648 {
		t.Fatalf("setup: expected keytag 55648, got %d", k.KeyTag())
	}
	return k
}

// rfc6605P384Key is the RFC 6605 section 6.2 example DNSKEY (keytag 10771).
func rfc6605P384Key(t *testing.T) *DNSKEY {
	t.Helper()
	k := testRR(`example.net. 3600 IN DNSKEY 257 3 14 (
		xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1
		w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8
		/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40 )`).(*DNSKEY)
	if k.KeyTag() != 10771 {
		t.Fatalf("setup: expected keytag 10771, got %d", k.KeyTag())
	}
	return k
}

func mustDS(t *testing.T, s string) *DS {
	t.Helper()
	return testRR(s).(*DS)
}

// TestDSMatchKeysHappyPath verifies that a correct DS/DNSKEY combination
// yields an OK pair whose digest really corresponds to the DS record.
func TestDSMatchKeysHappyPath(t *testing.T) {
	key := rfc6605P256Key(t)
	ds := mustDS(t, `example.net. 3600 IN DS 55648 13 2 (
		b4c8c1fe2e7477127b27115656ad6256f424625bf5c1
		e2770ce6d6e37df61d17 )`)

	e := DSMatchKeys(ds, []*DNSKEY{key}, DSKeySetNew)
	if e.Reason != DSMatchOK {
		t.Fatalf("expected DSMatchOK, got %v (%s)", e.Reason, e.Reason)
	}
	if e.Pair == nil {
		t.Fatal("expected a pair, got nil")
	}
	if e.Pair.DS != ds || e.Pair.DNSKEY != key {
		t.Fatal("pair must point at the exact input records")
	}
	if e.Pair.KeySet != DSKeySetNew {
		t.Fatalf("expected key set %d, got %d", DSKeySetNew, e.Pair.KeySet)
	}
	if e.Pair.KeyTagMismatch {
		t.Fatal("keytag should match for the RFC vector")
	}
	// Traceability: the pair must lead back to an equal DS digest.
	back := key.ToDS(ds.DigestType)
	if back == nil || !strings.EqualFold(back.Digest, ds.Digest) {
		t.Fatal("pair is not backed by an equal recomputed DS digest")
	}
}

// TestDSMatchKeysKeyTagCollisionIsNotIdentity makes sure an equal key tag
// alone never establishes a pair; name, algorithm and digest must agree.
func TestDSMatchKeysKeyTagCollisionIsNotIdentity(t *testing.T) {
	key := rfc6605P256Key(t) // keytag 55648, algorithm 13

	// Same keytag on paper, but a different algorithm: no pair may be
	// produced, no matter how tempting the identical keytag looks.
	ds := mustDS(t, `example.net. 3600 IN DS 55648 8 2 (
		0000000000000000000000000000000000000000000000000000000000000000 )`)

	e := DSMatchKeys(ds, []*DNSKEY{key}, DSKeySetOld)
	if e.Reason == DSMatchOK || e.Pair != nil {
		t.Fatalf("a matching keytag with wrong algorithm must not pair: %v", e.Reason)
	}
	if e.Reason != DSMatchAlgorithmMismatch {
		t.Fatalf("expected algorithm mismatch, got %v", e.Reason)
	}

	// Same algorithm now, but a digest that does not correspond to the key.
	ds2 := mustDS(t, `example.net. 3600 IN DS 55648 13 2 (
		deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef )`)
	e2 := DSMatchKeys(ds2, []*DNSKEY{key}, DSKeySetOld)
	if e2.Reason != DSMatchDigestMismatch || e2.Pair != nil {
		t.Fatalf("expected digest mismatch, got %v", e2.Reason)
	}
	if len(e2.Candidates) != 1 || e2.Candidates[0] != key {
		t.Fatal("the same-named same-algorithm key must be reported as candidate evidence")
	}
}

// TestDSMatchKeysNameMismatch covers a DS for a different owner name.
func TestDSMatchKeysNameMismatch(t *testing.T) {
	key := rfc6605P256Key(t)
	ds := mustDS(t, `other.example.net. 3600 IN DS 55648 13 2 (
		b4c8c1fe2e7477127b27115656ad6256f424625bf5c1
		e2770ce6d6e37df61d17 )`)

	e := DSMatchKeys(ds, []*DNSKEY{key}, DSKeySetNew)
	if e.Reason != DSMatchNameMismatch || e.Pair != nil {
		t.Fatalf("expected name mismatch, got %v", e.Reason)
	}
}

// TestDSMatchKeysCaseInsensitive verifies name and digest casing do not
// affect identity.
func TestDSMatchKeysCaseInsensitive(t *testing.T) {
	key := rfc6605P256Key(t)
	// Upper-case owner name and upper-case digest.
	ds := mustDS(t, `EXAMPLE.NET. 3600 IN DS 55648 13 2 (
		B4C8C1FE2E7477127B27115656AD6256F424625BF5C1
		E2770CE6D6E37DF61D17 )`)

	e := DSMatchKeys(ds, []*DNSKEY{key}, DSKeySetNew)
	if e.Reason != DSMatchOK || e.Pair == nil {
		t.Fatalf("case-insensitive name/digest must still pair: %v", e.Reason)
	}
}

// TestDSMatchKeysKeyTagMismatchStillPairs covers a DS with a wrong key tag
// but a correct digest: the digest is authoritative, the inconsistency is
// flagged rather than silently ignored.
func TestDSMatchKeysKeyTagMismatchStillPairs(t *testing.T) {
	key := rfc6605P256Key(t)
	good := key.ToDS(SHA256)
	good.KeyTag = 1 // deliberately wrong keytag

	e := DSMatchKeys(good, []*DNSKEY{key}, DSKeySetNew)
	if e.Reason != DSMatchOK || e.Pair == nil {
		t.Fatalf("digest-backed pair must survive a wrong keytag: %v", e.Reason)
	}
	if !e.Pair.KeyTagMismatch {
		t.Fatal("KeyTagMismatch must be set when the DS keytag is wrong")
	}
}

// TestDSMatchKeysBadInputs covers nil DS, empty key sets, unsupported
// digest types and malformed hex digests.
func TestDSMatchKeysBadInputs(t *testing.T) {
	key := rfc6605P256Key(t)
	good := key.ToDS(SHA256)

	if e := DSMatchKeys(nil, []*DNSKEY{key}, DSKeySetOld); e.Reason != DSMatchNilDS {
		t.Fatalf("nil DS: got %v", e.Reason)
	}
	if e := DSMatchKeys(good, nil, DSKeySetOld); e.Reason != DSMatchNoKeys {
		t.Fatalf("empty key set: got %v", e.Reason)
	}

	gost := *good
	gost.DigestType = GOST94
	if e := DSMatchKeys(&gost, []*DNSKEY{key}, DSKeySetOld); e.Reason != DSMatchUnsupportedDigest {
		t.Fatalf("GOST digest: got %v", e.Reason)
	}

	badHex := *good
	badHex.Digest = "zz"
	if e := DSMatchKeys(&badHex, []*DNSKEY{key}, DSKeySetOld); e.Reason != DSMatchBadDigest {
		t.Fatalf("bad hex digest: got %v", e.Reason)
	}
}

// TestDSMatchKeysDuplicateKeysAreNotAmbiguous verifies that identical
// copies of one DNSKEY collapse into a single pair instead of being treated
// as ambiguous material.
func TestDSMatchKeysDuplicateKeysAreNotAmbiguous(t *testing.T) {
	key := rfc6605P256Key(t)
	ds := key.ToDS(SHA256)
	dup := *key // byte-identical copy, separate pointer

	e := DSMatchKeys(ds, []*DNSKEY{key, &dup}, DSKeySetNew)
	if e.Reason != DSMatchOK || e.Pair == nil {
		t.Fatalf("identical duplicate keys must not be ambiguous: %v", e.Reason)
	}
	if len(e.Candidates) != 1 {
		t.Fatalf("duplicates must collapse to one candidate, got %d", len(e.Candidates))
	}

	// distinctDNSKEYs keeps distinct identities (flags, protocol,
	// algorithm, public key) and drops the rest.
	other := rfc6605P384Key(t)
	other.Hdr.Name = key.Hdr.Name
	got := distinctDNSKEYs([]*DNSKEY{key, &dup, other})
	if len(got) != 2 {
		t.Fatalf("distinctDNSKEYs: expected 2 identities, got %d", len(got))
	}
}

// TestDSRolloverMatchFullRollover exercises the whole rotation: an old key
// still attested by the parent, a new key already attested by the parent,
// an extra DS whose key is absent from both sets, and a child key with no
// parent attestation.
func TestDSRolloverMatchFullRollover(t *testing.T) {
	oldKey := rfc6605P256Key(t)
	newKey := rfc6605P384Key(t)
	newKey.Hdr.Name = "example.net."

	oldDS := oldKey.ToDS(SHA256)
	newDS := newKey.ToDS(SHA384)
	// A third DS that no presented key can satisfy (wrong digest).
	orphanDS := mustDS(t, `example.net. 3600 IN DS 4242 13 2 (
		aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa )`)
	// An unattested extra key in the new set (no DS references it).
	extra := rfc6605P384Key(t)
	extra.Hdr.Name = "example.net."

	oldKeys := []*DNSKEY{oldKey}
	newKeys := []*DNSKEY{newKey, extra}

	report := DSRolloverMatch([]*DS{oldDS, newDS, orphanDS}, oldKeys, newKeys)

	// 3 DS x 2 sets = 6 evidence entries, old-set evidence first per DS.
	if len(report.Evidence) != 6 {
		t.Fatalf("expected 6 evidence entries, got %d", len(report.Evidence))
	}

	// Legacy pair: oldDS against the old set only.
	if len(report.LegacyPairs) != 1 {
		t.Fatalf("expected 1 legacy pair, got %d", len(report.LegacyPairs))
	}
	if report.LegacyPairs[0].DS != oldDS || report.LegacyPairs[0].DNSKEY != oldKey {
		t.Fatal("legacy pair must link oldDS and oldKey")
	}
	if report.LegacyPairs[0].KeySet != DSKeySetOld {
		t.Fatal("legacy pair must be tagged DSKeySetOld")
	}

	// New pair: newDS against the new set only.
	if len(report.NewPairs) != 1 {
		t.Fatalf("expected 1 new pair, got %d", len(report.NewPairs))
	}
	if report.NewPairs[0].DS != newDS || report.NewPairs[0].DNSKEY != newKey {
		t.Fatal("new pair must link newDS and newKey")
	}
	if report.NewPairs[0].KeySet != DSKeySetNew {
		t.Fatal("new pair must be tagged DSKeySetNew")
	}

	// Every pair traces back to an equal DS digest.
	for _, p := range report.Pairs() {
		back := p.DNSKEY.ToDS(p.DS.DigestType)
		if back == nil || !strings.EqualFold(back.Digest, p.DS.Digest) {
			t.Fatalf("pair %s is not backed by an equal digest", p.DNSKEY.Hdr.Name)
		}
	}
	if len(report.Pairs()) != 2 {
		t.Fatalf("Pairs() should return both pairs, got %d", len(report.Pairs()))
	}

	// Orphan DS: missing evidence in both sets, each with its precise
	// reason. The old set has an algorithm-13 key but the wrong digest;
	// the new set only holds algorithm-14 keys, so the algorithm differs.
	orphanOld := report.Evidence[4] // indices: oldDS(0,1), newDS(2,3), orphan(4,5)
	orphanNew := report.Evidence[5]
	if orphanOld.DS != orphanDS || orphanNew.DS != orphanDS {
		t.Fatal("evidence ordering must follow DS input order")
	}
	if orphanOld.Reason != DSMatchDigestMismatch || orphanOld.Pair != nil {
		t.Fatalf("orphan DS vs old set: got %v", orphanOld.Reason)
	}
	if orphanNew.Reason != DSMatchAlgorithmMismatch || orphanNew.Pair != nil {
		t.Fatalf("orphan DS vs new set: got %v", orphanNew.Reason)
	}
	if len(orphanNew.Candidates) != 1 || orphanNew.Candidates[0] != newKey {
		t.Fatal("same-named but wrong-algorithm key must be listed as evidence")
	}

	// The extra new key has no parent attestation.
	if len(report.UnmatchedNewKeys) != 1 || report.UnmatchedNewKeys[0] != extra {
		t.Fatalf("expected extra to be unmatched, got %+v", report.UnmatchedNewKeys)
	}
	if len(report.UnmatchedOldKeys) != 0 {
		t.Fatalf("old key is attested, got unmatched %+v", report.UnmatchedOldKeys)
	}
}

// TestDSRolloverMatchOverlappingKey verifies that a key present in both
// sets yields both a legacy and a new pair (rollover overlap).
func TestDSRolloverMatchOverlappingKey(t *testing.T) {
	shared := rfc6605P256Key(t)
	ds := shared.ToDS(SHA256)

	report := DSRolloverMatch([]*DS{ds}, []*DNSKEY{shared}, []*DNSKEY{shared})
	if len(report.LegacyPairs) != 1 || len(report.NewPairs) != 1 {
		t.Fatalf("overlap: expected one pair per set, got %d/%d",
			len(report.LegacyPairs), len(report.NewPairs))
	}
	if report.LegacyPairs[0].DNSKEY != report.NewPairs[0].DNSKEY {
		t.Fatal("overlap pairs should reference the same key")
	}
	if len(report.UnmatchedOldKeys) != 0 || len(report.UnmatchedNewKeys) != 0 {
		t.Fatal("shared key is attested in both sets and must not be unmatched")
	}
}

// TestDSRolloverMatchNilAndEmptyInputs checks the degenerate cases without
// panics and with correctly empty reports.
func TestDSRolloverMatchNilAndEmptyInputs(t *testing.T) {
	key := rfc6605P256Key(t)

	if r := DSRolloverMatch(nil, nil, nil); len(r.Evidence) != 0 || len(r.Pairs()) != 0 {
		t.Fatal("nil inputs must produce an empty report")
	}

	// A nil DS inside the slice is reported, and keys with no DS are
	// unmatched.
	r := DSRolloverMatch([]*DS{nil}, []*DNSKEY{key}, nil)
	if len(r.Evidence) != 2 {
		t.Fatalf("expected 2 evidence entries (nil DS x 2 sets), got %d", len(r.Evidence))
	}
	for _, e := range r.Evidence {
		if e.Reason != DSMatchNilDS {
			t.Fatalf("nil DS evidence: got %v", e.Reason)
		}
	}
	if len(r.UnmatchedOldKeys) != 1 || r.UnmatchedOldKeys[0] != key {
		t.Fatal("key with only a nil DS must be reported unmatched")
	}
	if !strings.Contains(DSMatchNilDS.String(), "nil DS") {
		t.Fatal("nil-DS reason text should mention the nil record")
	}
}

// TestDSRolloverMatchDoesNotMutateInputs ensures input records stay
// untouched and output references the original pointers.
func TestDSRolloverMatchDoesNotMutateInputs(t *testing.T) {
	oldKey := rfc6605P256Key(t)
	newKey := rfc6605P384Key(t)
	newKey.Hdr.Name = "example.net."
	oldDS := oldKey.ToDS(SHA256)
	newDS := newKey.ToDS(SHA384)

	wantOldKey := *oldKey
	wantNewKey := *newKey
	wantOldDS := *oldDS
	wantNewDS := *newDS

	report := DSRolloverMatch([]*DS{oldDS, newDS},
		[]*DNSKEY{oldKey}, []*DNSKEY{newKey})

	if !reflect.DeepEqual(*oldKey, wantOldKey) || !reflect.DeepEqual(*newKey, wantNewKey) {
		t.Fatal("input DNSKEY records were modified")
	}
	if !reflect.DeepEqual(*oldDS, wantOldDS) || !reflect.DeepEqual(*newDS, wantNewDS) {
		t.Fatal("input DS records were modified")
	}
	for _, p := range report.Pairs() {
		if (p.KeySet == DSKeySetOld && p.DS != oldDS) ||
			(p.KeySet == DSKeySetNew && p.DS != newDS) {
			t.Fatal("pairs must reference the original DS pointers")
		}
	}
}

// TestDSMatchReasonStrings makes sure every reason has a descriptive,
// non-empty explanation, including the unknown-value fallback.
func TestDSMatchReasonStrings(t *testing.T) {
	reasons := []DSMatchReason{
		DSMatchOK, DSMatchNoKeys, DSMatchNameMismatch, DSMatchAlgorithmMismatch,
		DSMatchDigestMismatch, DSMatchAmbiguous, DSMatchUnsupportedDigest,
		DSMatchBadDigest, DSMatchNilDS,
	}
	for _, r := range reasons {
		if r.String() == "" || r.String() == "unknown DS match reason" {
			t.Fatalf("reason %d has no explanation", r)
		}
	}
	if DSMatchReason(255).String() != "unknown DS match reason" {
		t.Fatal("unknown reason should use the fallback explanation")
	}
}

// TestDSRolloverMatchMultipleDigestTypes checks that the same key can be
// attested by several DS records with different digest types and that each
// DS is paired independently.
func TestDSRolloverMatchMultipleDigestTypes(t *testing.T) {
	key := rfc6605P256Key(t)
	ds1 := key.ToDS(SHA1)
	ds2 := key.ToDS(SHA256)

	report := DSRolloverMatch([]*DS{ds1, ds2}, nil, []*DNSKEY{key})
	if len(report.NewPairs) != 2 {
		t.Fatalf("expected 2 new pairs (SHA1+SHA256), got %d", len(report.NewPairs))
	}
	for _, p := range report.NewPairs {
		if p.DNSKEY != key {
			t.Fatal("both pairs should attest the same key")
		}
	}
}

// TestDSMatchKeysAmbiguous exercises the non-unique evidence branch: when
// two distinct DNSKEY identities both recompute to the DS digest, no pair
// may be claimed and every candidate must be listed. Real key material
// cannot produce this, so the digest computation is stubbed for the test.
func TestDSMatchKeysAmbiguous(t *testing.T) {
	key1 := rfc6605P256Key(t)
	key2 := rfc6605P384Key(t)
	key2.Hdr.Name = key1.Hdr.Name
	key2.Algorithm = key1.Algorithm // force same algorithm, distinct identity
	ds := key1.ToDS(SHA256)

	orig := dsDigestForKey
	defer func() { dsDigestForKey = orig }()
	dsDigestForKey = func(_ *DNSKEY, digestType uint8) *DS {
		return &DS{
			Hdr:        ds.Hdr,
			KeyTag:     ds.KeyTag,
			Algorithm:  ds.Algorithm,
			DigestType: digestType,
			Digest:     ds.Digest,
		}
	}

	e := DSMatchKeys(ds, []*DNSKEY{key1, key2}, DSKeySetNew)
	if e.Reason != DSMatchAmbiguous || e.Pair != nil {
		t.Fatalf("distinct keys sharing a digest must be ambiguous, got %v", e.Reason)
	}
	if len(e.Candidates) != 2 {
		t.Fatalf("ambiguous evidence must list both candidates, got %d", len(e.Candidates))
	}
}

// TestDSMatchKeysToDSFailure covers a DNSKEY whose digest cannot be
// recomputed (ToDS returns nil): it counts as a non-matching candidate
// rather than crashing the scan.
func TestDSMatchKeysToDSFailure(t *testing.T) {
	key := rfc6605P256Key(t)
	ds := key.ToDS(SHA256)

	orig := dsDigestForKey
	defer func() { dsDigestForKey = orig }()
	dsDigestForKey = func(_ *DNSKEY, _ uint8) *DS { return nil }

	e := DSMatchKeys(ds, []*DNSKEY{key}, DSKeySetOld)
	if e.Reason != DSMatchDigestMismatch || e.Pair != nil {
		t.Fatalf("uncomputable digest must be a digest mismatch, got %v", e.Reason)
	}
	if len(e.Candidates) != 1 || e.Candidates[0] != key {
		t.Fatal("the uncomputable key must remain listed as a candidate")
	}
}

// TestDSMatchKeysNilKeyEntriesAreSkipped verifies nil pointers inside the
// key slice are ignored instead of dereferenced.
func TestDSMatchKeysNilKeyEntriesAreSkipped(t *testing.T) {
	key := rfc6605P256Key(t)
	ds := key.ToDS(SHA256)

	e := DSMatchKeys(ds, []*DNSKEY{nil, key, nil}, DSKeySetNew)
	if e.Reason != DSMatchOK || e.Pair == nil || e.Pair.DNSKEY != key {
		t.Fatalf("nil key entries must be skipped, got %v", e.Reason)
	}
}

// TestDSMatchKeysNonFqdnNames verifies names without a trailing dot are
// canonicalized before comparison.
func TestDSMatchKeysNonFqdnNames(t *testing.T) {
	key := rfc6605P256Key(t)
	ds := key.ToDS(SHA256)
	key.Hdr.Name = "example.net"
	ds.Hdr.Name = "example.net"

	e := DSMatchKeys(ds, []*DNSKEY{key}, DSKeySetNew)
	if e.Reason != DSMatchOK || e.Pair == nil {
		t.Fatalf("non-FQDN matching names should pair, got %v", e.Reason)
	}
}
