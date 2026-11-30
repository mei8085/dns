package dns

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"fmt"
)

// Certificate Usage field values of a TLSA record, see RFC 6698, Section 2.1.1.
// The usage tells how the certificate the association data was computed from
// is to be used when validating a TLS service; interpreting it is left to the
// caller, TLSA matching only compares bytes.
const (
	// TLSAUsagePKIXTA is PKIX-TA (0): a CA that constrains the PKIX trust
	// anchor the certificate chain must validate under.
	TLSAUsagePKIXTA uint8 = 0
	// TLSAUsagePKIXEE is PKIX-EE (1): the end entity certificate, which must
	// also validate under PKIX.
	TLSAUsagePKIXEE uint8 = 1
	// TLSAUsageDANETA is DANE-TA (2): a trust anchor used instead of PKIX.
	TLSAUsageDANETA uint8 = 2
	// TLSAUsageDANEEE is DANE-EE (3): the end entity certificate used
	// instead of PKIX.
	TLSAUsageDANEEE uint8 = 3
)

// Selector field values of a TLSA record, see RFC 6698, Section 2.1.2.
// The selector determines which part of a certificate the association data
// covers.
const (
	// TLSASelectorFullCertificate is Selector 0: the association data is
	// derived from the complete DER-encoded certificate (cert.Raw).
	TLSASelectorFullCertificate uint8 = 0
	// TLSASelectorSubjectPublicKeyInfo is Selector 1: the association data
	// is derived from the DER-encoded SubjectPublicKeyInfo
	// (cert.RawSubjectPublicKeyInfo).
	TLSASelectorSubjectPublicKeyInfo uint8 = 1
)

// Matching Type field values of a TLSA record, see RFC 6698, Section 2.1.3.
// The matching type determines how the selected certificate material is
// reduced to the association data.
const (
	// TLSAMatchingTypeFull is Matching Type 0: the selected material is
	// carried in the record without any hashing.
	TLSAMatchingTypeFull uint8 = 0
	// TLSAMatchingTypeSHA256 is Matching Type 1: the selected material is
	// hashed with SHA-256.
	TLSAMatchingTypeSHA256 uint8 = 1
	// TLSAMatchingTypeSHA512 is Matching Type 2: the selected material is
	// hashed with SHA-512.
	TLSAMatchingTypeSHA512 uint8 = 2
)

// TLSAMatchReason explains the relation that [TLSAMatch] or [TLSA.Match]
// established between one TLSA record and one candidate certificate. It
// describes a comparison of association data only; it is not a TLS
// authentication or trust decision.
type TLSAMatchReason uint8

const (
	// TLSAMatchNone is the zero value: no comparison was made between the
	// record and the certificate.
	TLSAMatchNone TLSAMatchReason = iota
	// TLSAMatchAssociationData means the association data carried in the
	// record equals the association data computed from the certificate
	// under the record's selector and matching type.
	//
	// This says the bytes agree. Whether that agreement is sufficient for
	// a given TLS connection depends on the record's usage (PKIX-EE,
	// DANE-EE, PKIX-TA or DANE-TA) and on validation the caller still has
	// to perform, such as PKIX chain validation and identifier checks.
	TLSAMatchAssociationData
	// TLSAMatchMismatch means the record could be interpreted, but its
	// association data differs from the association data computed from the
	// certificate.
	TLSAMatchMismatch
	// TLSAMatchUnsupportedSelector means the record's selector is not one
	// this library can compute, so no comparison is possible.
	TLSAMatchUnsupportedSelector
	// TLSAMatchUnsupportedMatchingType means the record's matching type is
	// not one this library can compute, so no comparison is possible.
	TLSAMatchUnsupportedMatchingType
	// TLSAMatchBadData means the record's association data is not the
	// hexadecimal encoding required by RFC 6698 and therefore cannot be
	// compared.
	TLSAMatchBadData
	// TLSAMatchNilCertificate means no certificate was supplied for the
	// comparison.
	TLSAMatchNilCertificate
	// TLSAMatchNilRecord means a nil TLSA record was supplied for the
	// comparison.
	TLSAMatchNilRecord
)

// String returns the human-readable explanation of the match reason.
func (r TLSAMatchReason) String() string {
	switch r {
	case TLSAMatchNone:
		return "no comparison made"
	case TLSAMatchAssociationData:
		return "association data matches"
	case TLSAMatchMismatch:
		return "association data does not match"
	case TLSAMatchUnsupportedSelector:
		return "unsupported TLSA selector"
	case TLSAMatchUnsupportedMatchingType:
		return "unsupported TLSA matching type"
	case TLSAMatchBadData:
		return "TLSA association data is not valid hexadecimal"
	case TLSAMatchNilCertificate:
		return "nil certificate"
	case TLSAMatchNilRecord:
		return "nil TLSA record"
	default:
		return "unknown TLSA match reason"
	}
}

// TLSAAssociation is the traceable result of comparing one TLSA record with
// one candidate certificate. It records the declared usage, selector and
// matching type of the record, together with the association data that was
// actually computed from the certificate, so the caller can see the exact
// basis of the comparison.
//
// A TLSAAssociation with reason [TLSAMatchAssociationData] establishes only
// that the record's association data and the certificate material agree
// byte for byte. It is not a statement that the certificate is trustworthy
// for the named TLS service, and it does not validate a certificate chain.
//
// The zero value has reason [TLSAMatchNone] and reports no match.
type TLSAAssociation struct {
	// Record is the TLSA record that was compared. It is the same pointer
	// that was passed in; input records are never modified.
	Record *TLSA
	// Certificate is the candidate certificate that was compared. It is the
	// same pointer that was passed in; input certificates are never
	// modified.
	Certificate *x509.Certificate
	// CertificateIndex is the position of Certificate in the certificate
	// slice passed to [TLSAMatch]. It is -1 for an association produced by
	// [TLSA.Match], which takes a single certificate.
	CertificateIndex int
	// Usage is the record's declared Certificate Usage field (one of the
	// TLSAUsage constants). It is interpreted by the caller according to
	// RFC 6698; the matcher only carries it.
	Usage uint8
	// Selector is the record's declared Selector field (one of the
	// TLSASelector constants), telling whether the association data covers
	// the complete certificate or its SubjectPublicKeyInfo.
	Selector uint8
	// MatchingType is the record's declared Matching Type field (one of
	// the TLSAMatchingType constants), telling whether the selected
	// material is hashed and with which digest.
	MatchingType uint8
	// Computed is the association data computed from Certificate under the
	// record's selector and matching type, as lowercase hexadecimal in the
	// same form as [CertificateToDANE]. It is empty when no comparison
	// could be made (for example for an unsupported selector or a nil
	// certificate).
	Computed string
	// Reason is the established relation: agreement of the association
	// data, a mismatch, or why no comparison was possible.
	Reason TLSAMatchReason
}

// Matched reports whether the record's association data equals the material
// computed from the certificate. It reports the byte-level association only;
// see [TLSAAssociation] for what a match does and does not establish.
func (a TLSAAssociation) Matched() bool { return a.Reason == TLSAMatchAssociationData }

// TLSAMatchError describes a TLSA record that could not be interpreted at
// all, so that no per-certificate association could be computed for it.
type TLSAMatchError struct {
	// Record is the offending record, or nil for a nil input entry.
	Record *TLSA
	// Reason is the precise reason the record could not be interpreted.
	Reason TLSAMatchReason
	// Err carries the human-readable detail.
	Err error
}

// Error implements the error interface.
func (e TLSAMatchError) Error() string {
	if e.Record == nil {
		return "dns: " + e.Err.Error()
	}
	return "dns: TLSA record " + e.Record.Hdr.Name + ": " + e.Err.Error()
}

// Unwrap returns the underlying error.
func (e TLSAMatchError) Unwrap() error { return e.Err }

// TLSAMatchReport is the full, traceable outcome of matching a set of TLSA
// records against a set of candidate certificates. Every interpretable record
// is compared with every certificate, and every comparison is represented, so
// that missing evidence is never silent.
//
// Input records and certificates are never modified; all references point
// back at the values that were handed in.
type TLSAMatchReport struct {
	// Associations holds one entry per (record, certificate) combination,
	// in input order: each record against the certificates in the order
	// given to [TLSAMatch]. Both matches and mismatches are represented.
	Associations []TLSAAssociation
	// Bad holds one entry per record that could not be interpreted (nil
	// record, unsupported selector or matching type, association data that
	// is not hexadecimal). Such a record yields no associations, but the
	// remaining records are still matched normally.
	Bad []TLSAMatchError
	// UnmatchedCertificateIndexes lists the positions in the certificate
	// slice for which no record's association data matched. It lets a
	// caller distinguish "matched nothing" from "was never compared"; an
	// empty report with records in Bad lists every certificate here.
	UnmatchedCertificateIndexes []int
}

// Matches returns every association whose association data matched, in
// report order.
//
// A match is the agreement of association data for one record and one
// certificate. It does not by itself establish TLS trust; see
// [TLSAAssociation].
func (r *TLSAMatchReport) Matches() []TLSAAssociation {
	var out []TLSAAssociation
	for _, a := range r.Associations {
		if a.Reason == TLSAMatchAssociationData {
			out = append(out, a)
		}
	}
	return out
}

// RecordsForCertificateIndex returns the distinct TLSA records whose
// association data matched the certificate at position i of the certificate
// slice passed to [TLSAMatch], preserving record input order. During a
// certificate rollover this lets the old and the new certificate each be
// attributed its own TLSA sources.
//
// An out-of-range or unmatched index yields nil.
func (r *TLSAMatchReport) RecordsForCertificateIndex(i int) []*TLSA {
	var out []*TLSA
	seen := make(map[*TLSA]bool)
	for _, a := range r.Associations {
		if a.CertificateIndex != i || a.Reason != TLSAMatchAssociationData {
			continue
		}
		if seen[a.Record] {
			continue
		}
		seen[a.Record] = true
		out = append(out, a.Record)
	}
	return out
}

// Match compares one TLSA record against one certificate and returns the
// association, carrying the record's declared usage, selector and matching
// type as well as the association data computed from the certificate.
//
// A match ([TLSAMatchAssociationData]) means only that the record's
// association data equals the certificate material under the record's
// selector and matching type. It is not a trust decision: the usage of the
// record, PKIX validation and identifier checks are left to the caller.
// [TLSA.Verify] keeps its original exact-string behaviour.
//
// A nil receiver yields a TLSAMatchNilRecord association, and a nil
// certificate yields a TLSAMatchNilCertificate association.
func (rr *TLSA) Match(cert *x509.Certificate) TLSAAssociation {
	if rr == nil {
		return TLSAAssociation{Reason: TLSAMatchNilRecord, CertificateIndex: -1}
	}
	if reason, err := rr.checkMatchParameters(); err != nil {
		return TLSAAssociation{
			Record:           rr,
			Certificate:      cert,
			CertificateIndex: -1,
			Usage:            rr.Usage,
			Selector:         rr.Selector,
			MatchingType:     rr.MatchingType,
			Reason:           reason,
		}
	}
	return rr.association(cert)
}

// association computes the relation between rr and cert. The record's
// selector, matching type and association data must already be known to be
// interpretable.
func (rr *TLSA) association(cert *x509.Certificate) TLSAAssociation {
	a := TLSAAssociation{
		Record:           rr,
		Certificate:      cert,
		CertificateIndex: -1,
		Usage:            rr.Usage,
		Selector:         rr.Selector,
		MatchingType:     rr.MatchingType,
	}
	if cert == nil {
		a.Reason = TLSAMatchNilCertificate
		return a
	}

	// checkMatchParameters already restricted the selector and matching type
	// to the pairs CertificateToDANE supports, so this error is unreachable.
	// If it ever occurs, report it under the same reason the parameter check
	// would have used, rather than inventing an association.
	computed, err := CertificateToDANE(rr.Selector, rr.MatchingType, cert)
	if err != nil {
		a.Reason, _ = rr.checkMatchParameters()
		if a.Reason == TLSAMatchNone {
			a.Reason = TLSAMatchUnsupportedSelector
		}
		return a
	}
	a.Computed = computed

	// Both strings are validated hexadecimal, so the decoded bytes compare
	// the association data independent of hex digit case.
	recordData, err := hex.DecodeString(rr.Certificate)
	if err != nil {
		a.Reason = TLSAMatchBadData
		return a
	}
	computedData, err := hex.DecodeString(computed)
	if err != nil {
		a.Reason = TLSAMatchBadData
		return a
	}
	if bytes.Equal(recordData, computedData) {
		a.Reason = TLSAMatchAssociationData
		return a
	}
	a.Reason = TLSAMatchMismatch
	return a
}

// checkMatchParameters reports whether the record can be compared at all, and
// if not, why. A nil error means the selector and matching type are supported
// and the association data is valid hexadecimal; the reason is then
// TLSAMatchNone.
func (rr *TLSA) checkMatchParameters() (TLSAMatchReason, error) {
	switch rr.Selector {
	case TLSASelectorFullCertificate, TLSASelectorSubjectPublicKeyInfo:
	default:
		return TLSAMatchUnsupportedSelector, fmt.Errorf("dns: unsupported TLSA selector: %d", rr.Selector)
	}
	switch rr.MatchingType {
	case TLSAMatchingTypeFull, TLSAMatchingTypeSHA256, TLSAMatchingTypeSHA512:
	default:
		return TLSAMatchUnsupportedMatchingType, fmt.Errorf("dns: unsupported TLSA matching type: %d", rr.MatchingType)
	}
	if _, err := hex.DecodeString(rr.Certificate); err != nil {
		return TLSAMatchBadData, fmt.Errorf("dns: TLSA association data is not valid hexadecimal: %w", err)
	}
	return TLSAMatchNone, nil
}

// TLSAMatch compares every TLSA record with every candidate certificate and
// reports each comparison. It is intended for the situation where one TLSA
// RRset covers more than one certificate, as happens while a certificate is
// being rotated: the old and the new certificate can both be supplied and
// each gets the records it actually matches.
//
// Every interpretable record is compared with every certificate, including
// records and certificates for which the comparison fails, so the report
// shows the full matrix of relations. A record that cannot be interpreted
// (nil record, unsupported selector or matching type, association data that
// is not hexadecimal) is reported in [TLSAMatchReport.Bad] and does not
// prevent the other records from being matched.
//
// A match is only the agreement of association data for one record and one
// certificate. It does not establish TLS trust, does not validate a
// certificate chain and does not apply the record's usage; those decisions
// remain with the caller. Records are compared using their own selector and
// matching type, so a match on the complete certificate and a match on the
// SubjectPublicKeyInfo remain distinct bases. Neither input slice is
// modified.
func TLSAMatch(records []*TLSA, certs []*x509.Certificate) *TLSAMatchReport {
	r := new(TLSAMatchReport)
	matched := make([]bool, len(certs))

	for _, rr := range records {
		if rr == nil {
			r.Bad = append(r.Bad, TLSAMatchError{
				Reason: TLSAMatchNilRecord,
				Err:    fmt.Errorf("nil TLSA record"),
			})
			continue
		}
		if _, err := rr.checkMatchParameters(); err != nil {
			reason, _ := rr.checkMatchParameters()
			r.Bad = append(r.Bad, TLSAMatchError{Record: rr, Reason: reason, Err: err})
			continue
		}
		for i, cert := range certs {
			a := rr.association(cert)
			a.CertificateIndex = i
			r.Associations = append(r.Associations, a)
			if a.Reason == TLSAMatchAssociationData {
				matched[i] = true
			}
		}
	}

	for i, ok := range matched {
		if !ok {
			r.UnmatchedCertificateIndexes = append(r.UnmatchedCertificateIndexes, i)
		}
	}
	return r
}
