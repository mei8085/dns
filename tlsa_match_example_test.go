package dns_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"time"

	"github.com/miekg/dns"
)

// Match a TLSA RRset that covers both the old and the new certificate while a
// server is rotating its certificate. Each comparison records the record's
// declared usage, selector and matching type plus the association data that was
// computed from the certificate, so the caller can see which TLSA records are
// the source for each candidate certificate.
func ExampleTLSA_Match_rollover() {
	oldCert := exampleCertificate(1, "old.example.org")
	newCert := exampleCertificate(2, "new.example.org")

	oldRecord := new(dns.TLSA)
	oldRecord.Hdr = dns.RR_Header{Name: "_443._tcp.example.org.", Rrtype: dns.TypeTLSA, Class: dns.ClassINET}
	_ = oldRecord.Sign(int(dns.TLSAUsageDANEEE), int(dns.TLSASelectorFullCertificate), int(dns.TLSAMatchingTypeSHA256), oldCert)

	newRecord := new(dns.TLSA)
	newRecord.Hdr = dns.RR_Header{Name: "_443._tcp.example.org.", Rrtype: dns.TypeTLSA, Class: dns.ClassINET}
	_ = newRecord.Sign(int(dns.TLSAUsageDANEEE), int(dns.TLSASelectorSubjectPublicKeyInfo), int(dns.TLSAMatchingTypeSHA256), newCert)

	certs := []*x509.Certificate{oldCert, newCert}
	report := dns.TLSAMatch([]*dns.TLSA{oldRecord, newRecord}, certs)

	for i, cert := range certs {
		for _, record := range report.RecordsForCertificateIndex(i) {
			// This only reports agreement of association data; whether it is
			// enough for the connection still depends on the record's usage and
			// on the caller's own validation.
			fmt.Printf("%s: TLSA %d %d %d matched\n",
				cert.Subject.CommonName, record.Usage, record.Selector, record.MatchingType)
		}
	}
	// Output:
	// old.example.org: TLSA 3 0 1 matched
	// new.example.org: TLSA 3 1 1 matched
}

// exampleCertificate builds a self-signed certificate for the example. Any
// error here would be a programming error in the example, so it panics.
func exampleCertificate(serial int64, cn string) *x509.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return cert
}
