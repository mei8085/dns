package dns

import (
	"encoding/hex"
	"strings"
)

// DSRolloverKeySet identifies which of the two child-zone DNSKEY sets
// supplied to [DSRolloverMatch] a key (or a derived pair) belongs to.
const (
	// DSKeySetOld is the child-zone DNSKEY set that is being rolled out
	// of service. Pairs backed by this set are the still-usable legacy
	// pairs of the rollover.
	DSKeySetOld = iota
	// DSKeySetNew is the child-zone DNSKEY set that is being rolled into
	// service. Pairs backed by this set are the newly established pairs
	// of the rollover.
	DSKeySetNew
)

// DSMatchReason explains why a parent DS record and a child DNSKEY set
// could not be turned into a trust pair, or why the evidence surrounding a
// pair is incomplete. The zero value (DSMatchOK) means a full,
// digest-backed pair exists.
type DSMatchReason uint8

const (
	// DSMatchOK means the DS and a DNSKEY share owner name and algorithm,
	// and the DS digest recomputed over that DNSKEY equals the digest
	// stored in the DS.
	DSMatchOK DSMatchReason = iota
	// DSMatchNoKeys means the child-zone DNSKEY set is empty, so the DS
	// has no candidate key to be paired with.
	DSMatchNoKeys
	// DSMatchNameMismatch means no DNSKEY shares the DS owner name. The
	// DS therefore attests a key of a different (sub-)zone than the keys
	// presented.
	DSMatchNameMismatch
	// DSMatchAlgorithmMismatch means a DNSKEY with the DS owner name
	// exists, but none of the same-named keys uses the DS algorithm.
	DSMatchAlgorithmMismatch
	// DSMatchDigestMismatch means a same-named, same-algorithm DNSKEY
	// exists, but recomputing the DS digest over it does not yield the
	// digest stored in the DS. The cryptographic identity does not match.
	DSMatchDigestMismatch
	// DSMatchAmbiguous means more than one distinct same-named,
	// same-algorithm DNSKEY recomputes to the DS digest, so the parent
	// record cannot be attributed to one unique key. Repeated, identical
	// copies of the same DNSKEY are not ambiguous.
	DSMatchAmbiguous
	// DSMatchUnsupportedDigest means the DS digest type is one for which
	// this library cannot recompute a digest, so the cryptographic
	// identity of the key cannot be checked.
	DSMatchUnsupportedDigest
	// DSMatchBadDigest means the hex digest carried by the DS record
	// cannot be decoded and therefore cannot be compared.
	DSMatchBadDigest
	// DSMatchNilDS means a nil DS record was encountered.
	DSMatchNilDS
)

// String returns the human-readable explanation of the reason.
func (r DSMatchReason) String() string {
	switch r {
	case DSMatchOK:
		return "ok: digest-backed pair"
	case DSMatchNoKeys:
		return "no DNSKEY candidates in this key set"
	case DSMatchNameMismatch:
		return "no DNSKEY with the DS owner name"
	case DSMatchAlgorithmMismatch:
		return "no same-named DNSKEY using the DS algorithm"
	case DSMatchDigestMismatch:
		return "recomputed digest does not match the DS digest"
	case DSMatchAmbiguous:
		return "digest matches more than one distinct DNSKEY"
	case DSMatchUnsupportedDigest:
		return "DS digest type cannot be recomputed by this library"
	case DSMatchBadDigest:
		return "DS digest is not valid hexadecimal"
	case DSMatchNilDS:
		return "nil DS record"
	default:
		return "unknown DS match reason"
	}
}

// DSKeyPair is one traceable parent/child trust pair: the parent DS record
// and the child DNSKEY whose cryptographic identity it attests. Every pair
// returned by [DSRolloverMatch] or [DSMatchKeys] is backed by an actual
// digest comparison — recomputing the DS digest over the DNSKEY yields
// ds.Digest (compared case-insensitively), with matching owner name and
// algorithm. A matching key tag alone never produces a pair.
type DSKeyPair struct {
	// DS is the parent-zone delegation signer record backing the pair.
	// It is the same pointer that was passed in; input records are never
	// modified.
	DS *DS
	// DNSKEY is the child-zone key the DS attests. It is the same
	// pointer that was passed in; input records are never modified.
	DNSKEY *DNSKEY
	// KeySet is DSKeySetOld or DSKeySetNew and tells whether this is a
	// still-usable legacy pair or a newly established pair.
	KeySet int
	// KeyTagMismatch is set when name, algorithm and digest all agree but
	// the key tag embedded in the DS differs from the key tag computed
	// from the DNSKEY. The pair remains cryptographically valid (the
	// digest is the authoritative identity), but the parent record's key
	// tag field is inconsistent and should be repaired.
	KeyTagMismatch bool
}

// DSKeyEvidence is the outcome of comparing one parent DS record against
// one child DNSKEY set. It is produced for every DS record, including ones
// for which no pair exists, so that missing evidence is never silent.
type DSKeyEvidence struct {
	// DS is the parent-zone DS record this evidence describes. It is the
	// same pointer that was passed in and is never modified.
	DS *DS
	// KeySet is DSKeySetOld or DSKeySetNew and identifies the child key
	// set this evidence was computed against.
	KeySet int
	// Pair is the digest-backed trust pair when Reason is DSMatchOK. It
	// is nil for every other reason.
	Pair *DSKeyPair
	// Reason is DSMatchOK for a pair, otherwise the precise reason the DS
	// could not be paired (or could not be uniquely paired) with this key
	// set.
	Reason DSMatchReason
	// Candidates lists the same-named, same-algorithm DNSKEYs that were
	// cryptographically relevant to the decision. For DSMatchDigestMismatch
	// it holds the keys whose digest did not match, for DSMatchAmbiguous
	// the distinct keys that all matched, and for DSMatchOK the single
	// matching key (identical repeated copies collapsed to one). It is nil
	// when no same-named, same-algorithm key exists.
	Candidates []*DNSKEY
}

// DSRolloverReport is the full, traceable result of matching the parent
// zone's DS records against the two DNSKEY sets present during a
// child-zone key rollover. Input records are never modified; all
// references point back at the records handed in.
type DSRolloverReport struct {
	// Evidence holds one entry per (DS record, key set) combination, in
	// input order: each DS against the old set followed by the same DS
	// against the new set. Both supported matches and missing evidence are
	// represented here.
	Evidence []DSKeyEvidence
	// LegacyPairs holds the still-usable pairs backed by the old key set,
	// in DS input order. Each entry is also present in Evidence.
	LegacyPairs []*DSKeyPair
	// NewPairs holds the newly established pairs backed by the new key
	// set, in DS input order. Each entry is also present in Evidence.
	NewPairs []*DSKeyPair
	// UnmatchedOldKeys lists old-set DNSKEYs that no parent DS record
	// attests: there is no DS whose name, algorithm and digest match the
	// key. Coinciding key tags never count as attestation.
	UnmatchedOldKeys []*DNSKEY
	// UnmatchedNewKeys lists new-set DNSKEYs that no parent DS record
	// attests.
	UnmatchedNewKeys []*DNSKEY
}

// Pairs returns every digest-backed pair found during the rollover, legacy
// pairs first (in DS input order) followed by new pairs (in DS input
// order).
func (r *DSRolloverReport) Pairs() []*DSKeyPair {
	pairs := make([]*DSKeyPair, 0, len(r.LegacyPairs)+len(r.NewPairs))
	pairs = append(pairs, r.LegacyPairs...)
	pairs = append(pairs, r.NewPairs...)
	return pairs
}

// DSMatchKeys compares one parent-zone DS record against one child-zone
// DNSKEY set and returns the resulting evidence.
//
// Identity is established only by the three elements defined by RFC 4034:
// owner name, algorithm and the actual DS digest recomputed over the
// DNSKEY wire data. The DS key tag is deliberately not used to decide
// identity: key tags are 16-bit checksums and distinct keys can carry the
// same tag, so an equal tag alone never makes a pair. A digest match with
// a mismatched tag is still reported as a pair, with
// DSKeyPair.KeyTagMismatch flagging the inconsistent parent record.
//
// The DS and the DNSKEYs are never modified. keySet is stored verbatim on
// the returned evidence and pair; pass DSKeySetOld or DSKeySetNew.
func DSMatchKeys(ds *DS, keys []*DNSKEY, keySet int) DSKeyEvidence {
	e := DSKeyEvidence{DS: ds, KeySet: keySet}
	if ds == nil {
		e.Reason = DSMatchNilDS
		return e
	}
	if len(keys) == 0 {
		e.Reason = DSMatchNoKeys
		return e
	}

	// The digest type must be one we can recompute and the stored digest
	// must be valid hex, otherwise the identity comparison is meaningless.
	if !supportedDSDigestType(ds.DigestType) {
		e.Reason = DSMatchUnsupportedDigest
		return e
	}
	if _, err := hex.DecodeString(ds.Digest); err != nil {
		e.Reason = DSMatchBadDigest
		return e
	}

	dsName := CanonicalName(ds.Hdr.Name)

	// Stage 1: same owner name (case-insensitive, fully qualified).
	var sameName []*DNSKEY
	for _, k := range keys {
		if k == nil {
			continue
		}
		if equal(CanonicalName(k.Hdr.Name), dsName) {
			sameName = append(sameName, k)
		}
	}
	if len(sameName) == 0 {
		e.Reason = DSMatchNameMismatch
		return e
	}

	// Stage 2: same algorithm among the same-named keys.
	var sameAlg []*DNSKEY
	for _, k := range sameName {
		if k.Algorithm == ds.Algorithm {
			sameAlg = append(sameAlg, k)
		}
	}
	if len(sameAlg) == 0 {
		e.Reason = DSMatchAlgorithmMismatch
		e.Candidates = distinctDNSKEYs(sameName)
		return e
	}

	// Stage 3: recompute the DS digest and compare the actual identity.
	var matched []*DNSKEY
	var wrongDigest []*DNSKEY
	for _, k := range sameAlg {
		computed := dsDigestForKey(k, ds.DigestType)
		if computed == nil {
			// The key's encoding cannot be packed for this digest type.
			wrongDigest = append(wrongDigest, k)
			continue
		}
		if strings.EqualFold(computed.Digest, ds.Digest) {
			matched = append(matched, k)
		} else {
			wrongDigest = append(wrongDigest, k)
		}
	}

	if len(matched) == 0 {
		e.Reason = DSMatchDigestMismatch
		e.Candidates = distinctDNSKEYs(wrongDigest)
		return e
	}

	// Collapse byte-identical copies of one DNSKEY (same flags, protocol,
	// algorithm and public key): repeated publication of a single key is
	// not ambiguity.
	unique := distinctDNSKEYs(matched)
	if len(unique) > 1 {
		e.Reason = DSMatchAmbiguous
		e.Candidates = unique
		return e
	}

	key := unique[0]
	e.Reason = DSMatchOK
	e.Candidates = unique
	e.Pair = &DSKeyPair{
		DS:             ds,
		DNSKEY:         key,
		KeySet:         keySet,
		KeyTagMismatch: key.KeyTag() != ds.KeyTag,
	}
	return e
}

// DSRolloverMatch matches the parent zone's DS records against the two
// child-zone DNSKEY sets that coexist during a key rollover. oldKeys is
// the set being retired and newKeys the set being introduced; either may
// be nil or empty.
//
// Each DS record is evaluated independently against each key set, so the
// returned report keeps the still-usable legacy pairs (old key set) and
// the newly established pairs (new key set) separate. A DS that attests a
// key present in both sets appears in both, which is the expected overlap
// while a rollover is in progress.
//
// A pair requires a matching owner name, a matching algorithm and an
// equal recomputed digest. Equal key tags alone never establish a pair.
// When no unique pair can be decided (wrong name, wrong algorithm, digest
// mismatch, multiple distinct matching keys, unsupported digest, ...) the
// corresponding evidence entry names the precise reason, and child keys
// that no DS attests are listed separately. None of the input records are
// modified.
func DSRolloverMatch(dsRecords []*DS, oldKeys, newKeys []*DNSKEY) *DSRolloverReport {
	r := new(DSRolloverReport)

	matchedOld := make(map[*DNSKEY]bool)
	matchedNew := make(map[*DNSKEY]bool)

	for _, ds := range dsRecords {
		eOld := DSMatchKeys(ds, oldKeys, DSKeySetOld)
		r.Evidence = append(r.Evidence, eOld)
		if eOld.Pair != nil {
			r.LegacyPairs = append(r.LegacyPairs, eOld.Pair)
			matchedOld[eOld.Pair.DNSKEY] = true
		}

		eNew := DSMatchKeys(ds, newKeys, DSKeySetNew)
		r.Evidence = append(r.Evidence, eNew)
		if eNew.Pair != nil {
			r.NewPairs = append(r.NewPairs, eNew.Pair)
			matchedNew[eNew.Pair.DNSKEY] = true
		}
	}

	for _, k := range oldKeys {
		if k != nil && !matchedOld[k] {
			r.UnmatchedOldKeys = append(r.UnmatchedOldKeys, k)
		}
	}
	for _, k := range newKeys {
		if k != nil && !matchedNew[k] {
			r.UnmatchedNewKeys = append(r.UnmatchedNewKeys, k)
		}
	}

	return r
}

// supportedDSDigestType reports whether this library can recompute a DS
// digest of the given digest-type code. GOST R 34.11-94 (digest type 3)
// and unknown types cannot be computed.
func supportedDSDigestType(digestType uint8) bool {
	switch digestType {
	case SHA1, SHA256, SHA384, SHA512:
		return true
	default:
		return false
	}
}

// dsDigestForKey recomputes the DS record of the given digest type for a
// DNSKEY. It is a package-level indirection so tests can exercise the
// non-unique (ambiguous) evidence branch, which cryptographically cannot
// arise from real key material.
var dsDigestForKey = func(key *DNSKEY, digestType uint8) *DS {
	return key.ToDS(digestType)
}

// dnskeyIdentity is the cryptographic identity of a DNSKEY for duplicate
// detection: everything that feeds the DS digest except the owner name
// (callers already grouped by name).
type dnskeyIdentity struct {
	flags     uint16
	protocol  uint8
	algorithm uint8
	publicKey string
}

// distinctDNSKEYs drops DNSKEYs with identical identity, preserving
// first-seen order.
func distinctDNSKEYs(keys []*DNSKEY) []*DNSKEY {
	seen := make(map[dnskeyIdentity]bool)
	var out []*DNSKEY
	for _, k := range keys {
		if k == nil {
			continue
		}
		id := dnskeyIdentity{k.Flags, k.Protocol, k.Algorithm, k.PublicKey}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, k)
	}
	return out
}
