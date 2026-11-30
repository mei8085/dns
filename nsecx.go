package dns

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"strings"
)

// HashName hashes a string (label) according to RFC 5155. It returns the hashed string in uppercase.
// It returns an empty string when the hash algorithm is not SHA1, the salt is
// invalid or the name cannot be packed.
func HashName(label string, ha uint8, iter uint16, salt string) string {
	hash, err := hashName(label, ha, iter, salt)
	if err != nil {
		return ""
	}
	return hash
}

// hashName is HashName, but reports why the name could not be hashed.
func hashName(label string, ha uint8, iter uint16, salt string) (string, error) {
	if ha != SHA1 {
		return "", fmt.Errorf("dns: unsupported NSEC3 hash algorithm: %d", ha)
	}

	wireSalt := make([]byte, hex.DecodedLen(len(salt)))
	n, err := packStringHex(salt, wireSalt, 0)
	if err != nil {
		return "", fmt.Errorf("dns: invalid NSEC3 salt %q: %w", salt, err)
	}
	wireSalt = wireSalt[:n]

	name := make([]byte, 255)
	off, err := PackDomainName(strings.ToLower(label), name, 0, nil, false)
	if err != nil {
		return "", fmt.Errorf("dns: invalid name to hash %q: %w", label, err)
	}
	name = name[:off]

	s := sha1.New()
	// k = 0
	s.Write(name)
	s.Write(wireSalt)
	nsec3 := s.Sum(nil)

	// k > 0
	for k := uint16(0); k < iter; k++ {
		s.Reset()
		s.Write(nsec3)
		s.Write(wireSalt)
		nsec3 = s.Sum(nsec3[:0])
	}

	return toBase32(nsec3), nil
}

// Cover returns true if a name is covered by the NSEC3 record.
func (rr *NSEC3) Cover(name string) bool {
	nameHash := HashName(name, rr.Hash, rr.Iterations, rr.Salt)
	owner := strings.ToUpper(rr.Hdr.Name)
	labelIndices := Split(owner)
	if len(labelIndices) < 2 {
		return false
	}
	ownerHash := owner[:labelIndices[1]-1]
	ownerZone := owner[labelIndices[1]:]
	if !IsSubDomain(ownerZone, strings.ToUpper(name)) { // name is outside owner zone
		return false
	}

	nextHash := rr.NextDomain

	// if empty interval found, try cover wildcard hashes so nameHash shouldn't match with ownerHash
	if ownerHash == nextHash && nameHash != ownerHash { // empty interval
		return true
	}
	if ownerHash > nextHash { // end of zone
		if nameHash > ownerHash { // covered since there is nothing after ownerHash
			return true
		}
		return nameHash < nextHash // if nameHash is before beginning of zone it is covered
	}
	if nameHash < ownerHash { // nameHash is before ownerHash, not covered
		return false
	}
	return nameHash < nextHash // if nameHash is before nextHash is it covered (between ownerHash and nextHash)
}

// Match returns true if a name matches the NSEC3 record
func (rr *NSEC3) Match(name string) bool {
	nameHash := HashName(name, rr.Hash, rr.Iterations, rr.Salt)
	owner := strings.ToUpper(rr.Hdr.Name)
	labelIndices := Split(owner)
	if len(labelIndices) < 2 {
		return false
	}
	ownerHash := owner[:labelIndices[1]-1]
	ownerZone := owner[labelIndices[1]:]
	if !IsSubDomain(ownerZone, strings.ToUpper(name)) { // name is outside owner zone
		return false
	}
	if ownerHash == nameHash {
		return true
	}
	return false
}

// NSEC3ProofKind describes the relation established between a queried name
// and a single NSEC3 record.
type NSEC3ProofKind int

const (
	// NSEC3ProofNone indicates the record proves nothing about the name.
	NSEC3ProofNone NSEC3ProofKind = iota
	// NSEC3ProofCover indicates the record's hash interval covers the hash of the name.
	NSEC3ProofCover
	// NSEC3ProofExactMatch indicates the record's owner hash equals the hash of the name.
	NSEC3ProofExactMatch
)

func (k NSEC3ProofKind) String() string {
	switch k {
	case NSEC3ProofNone:
		return "none"
	case NSEC3ProofCover:
		return "cover"
	case NSEC3ProofExactMatch:
		return "exact match"
	}
	return "unknown"
}

// NSEC3Evidence is a single established relation between a query name and an
// NSEC3 record. It carries the identity of the record the relation was derived
// from, so that multiple records each keep their own provenance.
type NSEC3Evidence struct {
	Kind  NSEC3ProofKind // the established relation
	Owner string         // owner name of the NSEC3 record providing the evidence
	Zone  string         // zone the record belongs to (owner name without the hash label)
	Hash  string         // hash of the query name under this record's parameters
}

// NSEC3ProofError describes an NSEC3 record that could not be interpreted,
// for instance because it uses an unknown hash algorithm or carries invalid
// parameters.
type NSEC3ProofError struct {
	Owner string // owner name of the offending record
	Err   error  // why the record could not be interpreted
}

// Error implements the error interface.
func (e NSEC3ProofError) Error() string {
	return "dns: NSEC3 record " + e.Owner + ": " + e.Err.Error()
}

// Unwrap returns the underlying error.
func (e NSEC3ProofError) Unwrap() error { return e.Err }

// NSEC3Proof is the outcome of interpreting a set of NSEC3 records against a
// query name, see NSEC3Prove.
type NSEC3Proof struct {
	Name     string            // canonical (uppercase) query name
	Evidence []NSEC3Evidence   // established relations, one per contributing record
	Bad      []NSEC3ProofError // records with uninterpretable algorithms or parameters
}

// Verdict returns the strongest relation established by the proof:
// NSEC3ProofExactMatch if any record exactly matches the name, NSEC3ProofCover
// if any record's hash interval covers it and NSEC3ProofNone otherwise.
//
// Note that a NSEC3ProofCover verdict on its own does not constitute a
// complete denial of existence proof as defined in RFC 5155: that requires a
// closest encloser proof built from up to three separate relations (matched
// closest encloser, covered next closer name and covered wildcard). A partial
// cover is never upgraded to such a conclusion here.
func (p *NSEC3Proof) Verdict() NSEC3ProofKind {
	kind := NSEC3ProofNone
	for _, e := range p.Evidence {
		if e.Kind > kind {
			kind = e.Kind
		}
	}
	return kind
}

// NSEC3Prove interprets the NSEC3 records found in rrs as proof for the query
// name name. Records of other types are ignored, so rrs may be a message
// section, such as Msg.Ns, directly.
//
// Each record is evaluated on its own with the hash algorithm, iterations and
// salt it carries; every established relation is reported as a separate
// NSEC3Evidence holding the identity of the record it came from and the zone
// that record belongs to. Records whose algorithm or parameters cannot be
// interpreted do not silently vanish: they are reported in Bad. Records that
// establish nothing about name contribute no evidence.
//
// The result is limited to the relations that could actually be established;
// in particular a covering record alone is not a complete denial of existence
// proof, see Verdict.
func NSEC3Prove(name string, rrs []RR) *NSEC3Proof {
	p := &NSEC3Proof{Name: strings.ToUpper(name)}
	for _, rr := range rrs {
		nsec3, ok := rr.(*NSEC3)
		if !ok {
			continue
		}
		kind, zone, nameHash, err := nsec3.nsec3Relation(name)
		if err != nil {
			p.Bad = append(p.Bad, NSEC3ProofError{Owner: nsec3.Hdr.Name, Err: err})
			continue
		}
		if kind == NSEC3ProofNone {
			continue
		}
		p.Evidence = append(p.Evidence, NSEC3Evidence{
			Kind:  kind,
			Owner: nsec3.Hdr.Name,
			Zone:  zone,
			Hash:  nameHash,
		})
	}
	return p
}

// nsec3Relation determines the relation between name and the NSEC3 record rr.
// Next to the relation it returns the zone the record belongs to and the hash
// of name under the record's parameters. An error is returned when the
// record's algorithm or parameters cannot be interpreted.
func (rr *NSEC3) nsec3Relation(name string) (kind NSEC3ProofKind, zone, nameHash string, err error) {
	owner := strings.ToUpper(rr.Hdr.Name)
	labelIndices := Split(owner)
	if len(labelIndices) < 2 {
		return NSEC3ProofNone, "", "", fmt.Errorf("dns: NSEC3 owner name %q does not contain a hash label", rr.Hdr.Name)
	}
	ownerHash := owner[:labelIndices[1]-1]
	zone = owner[labelIndices[1]:]

	nameHash, err = hashName(name, rr.Hash, rr.Iterations, rr.Salt)
	if err != nil {
		return NSEC3ProofNone, "", "", err
	}

	if !IsSubDomain(zone, strings.ToUpper(name)) { // name is outside owner zone
		return NSEC3ProofNone, zone, nameHash, nil
	}
	if ownerHash == nameHash {
		return NSEC3ProofExactMatch, zone, nameHash, nil
	}
	if nsec3IntervalCovers(ownerHash, rr.NextDomain, nameHash) {
		return NSEC3ProofCover, zone, nameHash, nil
	}
	return NSEC3ProofNone, zone, nameHash, nil
}

// nsec3IntervalCovers reports whether nameHash falls inside the interval
// (ownerHash, nextHash) on the NSEC3 hash circle. The owner hash itself is
// excluded: an exact match is a separate relation.
func nsec3IntervalCovers(ownerHash, nextHash, nameHash string) bool {
	if ownerHash == nextHash { // empty interval covers everything but the owner
		return nameHash != ownerHash
	}
	if ownerHash > nextHash { // interval wraps around the end of the hash space
		return nameHash > ownerHash || nameHash < nextHash
	}
	return nameHash > ownerHash && nameHash < nextHash
}
