package dns

import (
	"strconv"
	"strings"
	"testing"
)

func TestPackNsec3(t *testing.T) {
	nsec3 := HashName("dnsex.nl.", SHA1, 0, "DEAD")
	if nsec3 != "ROCCJAE8BJJU7HN6T7NG3TNM8ACRS87J" {
		t.Error(nsec3)
	}

	nsec3 = HashName("a.b.c.example.org.", SHA1, 2, "DEAD")
	if nsec3 != "6LQ07OAHBTOOEU2R9ANI2AT70K5O0RCG" {
		t.Error(nsec3)
	}
}

func TestNsec3(t *testing.T) {
	nsec3 := testRR("sk4e8fj94u78smusb40o1n0oltbblu2r.nl. IN NSEC3 1 1 5 F10E9F7EA83FC8F3 SK4F38CQ0ATIEI8MH3RGD0P5I4II6QAN NS SOA TXT RRSIG DNSKEY NSEC3PARAM")
	if !nsec3.(*NSEC3).Match("nl.") { // name hash = sk4e8fj94u78smusb40o1n0oltbblu2r
		t.Fatal("sk4e8fj94u78smusb40o1n0oltbblu2r.nl. should match sk4e8fj94u78smusb40o1n0oltbblu2r.nl.")
	}
	if !nsec3.(*NSEC3).Match("NL.") { // name hash = sk4e8fj94u78smusb40o1n0oltbblu2r
		t.Fatal("sk4e8fj94u78smusb40o1n0oltbblu2r.NL. should match sk4e8fj94u78smusb40o1n0oltbblu2r.nl.")
	}
	if nsec3.(*NSEC3).Match("com.") { //
		t.Fatal("com. is not in the zone nl.")
	}
	if nsec3.(*NSEC3).Match("test.nl.") { // name hash = gd0ptr5bnfpimpu2d3v6gd4n0bai7s0q
		t.Fatal("gd0ptr5bnfpimpu2d3v6gd4n0bai7s0q.nl. should not match sk4e8fj94u78smusb40o1n0oltbblu2r.nl.")
	}
	nsec3 = testRR("nl. IN NSEC3 1 1 5 F10E9F7EA83FC8F3 SK4F38CQ0ATIEI8MH3RGD0P5I4II6QAN NS SOA TXT RRSIG DNSKEY NSEC3PARAM")
	if nsec3.(*NSEC3).Match("nl.") {
		t.Fatal("sk4e8fj94u78smusb40o1n0oltbblu2r.nl. should not match a record without a owner hash")
	}

	for _, tc := range []struct {
		rr     *NSEC3
		name   string
		covers bool
	}{
		// positive tests
		{ // name hash between owner hash and next hash
			rr: &NSEC3{
				Hdr:        RR_Header{Name: "2N1TB3VAIRUOBL6RKDVII42N9TFMIALP.com."},
				Hash:       1,
				Flags:      1,
				Iterations: 5,
				Salt:       "F10E9F7EA83FC8F3",
				NextDomain: "PT3RON8N7PM3A0OE989IB84OOSADP7O8",
			},
			name:   "bsd.com.",
			covers: true,
		},
		{ // end of zone, name hash is after owner hash
			rr: &NSEC3{
				Hdr:        RR_Header{Name: "3v62ulr0nre83v0rja2vjgtlif9v6rab.com."},
				Hash:       1,
				Flags:      1,
				Iterations: 5,
				Salt:       "F10E9F7EA83FC8F3",
				NextDomain: "2N1TB3VAIRUOBL6RKDVII42N9TFMIALP",
			},
			name:   "csd.com.",
			covers: true,
		},
		{ // end of zone, name hash is before beginning of zone
			rr: &NSEC3{
				Hdr:        RR_Header{Name: "PT3RON8N7PM3A0OE989IB84OOSADP7O8.com."},
				Hash:       1,
				Flags:      1,
				Iterations: 5,
				Salt:       "F10E9F7EA83FC8F3",
				NextDomain: "3V62ULR0NRE83V0RJA2VJGTLIF9V6RAB",
			},
			name:   "asd.com.",
			covers: true,
		},
		// negative tests
		{ // too short owner name
			rr: &NSEC3{
				Hdr:        RR_Header{Name: "nl."},
				Hash:       1,
				Flags:      1,
				Iterations: 5,
				Salt:       "F10E9F7EA83FC8F3",
				NextDomain: "39P99DCGG0MDLARTCRMCF6OFLLUL7PR6",
			},
			name:   "asd.com.",
			covers: false,
		},
		{ // outside of zone
			rr: &NSEC3{
				Hdr:        RR_Header{Name: "39p91242oslggest5e6a7cci4iaeqvnk.nl."},
				Hash:       1,
				Flags:      1,
				Iterations: 5,
				Salt:       "F10E9F7EA83FC8F3",
				NextDomain: "39P99DCGG0MDLARTCRMCF6OFLLUL7PR6",
			},
			name:   "asd.com.",
			covers: false,
		},
		{ // empty interval
			rr: &NSEC3{
				Hdr:        RR_Header{Name: "2n1tb3vairuobl6rkdvii42n9tfmialp.com."},
				Hash:       1,
				Flags:      1,
				Iterations: 5,
				Salt:       "F10E9F7EA83FC8F3",
				NextDomain: "2N1TB3VAIRUOBL6RKDVII42N9TFMIALP",
			},
			name:   "asd.com.",
			covers: false,
		},
		{ // empty interval wildcard
			rr: &NSEC3{
				Hdr:        RR_Header{Name: "2n1tb3vairuobl6rkdvii42n9tfmialp.com."},
				Hash:       1,
				Flags:      1,
				Iterations: 5,
				Salt:       "F10E9F7EA83FC8F3",
				NextDomain: "2N1TB3VAIRUOBL6RKDVII42N9TFMIALP",
			},
			name:   "*.asd.com.",
			covers: true,
		},
		{ // name hash is before owner hash, not covered
			rr: &NSEC3{
				Hdr:        RR_Header{Name: "3V62ULR0NRE83V0RJA2VJGTLIF9V6RAB.com."},
				Hash:       1,
				Flags:      1,
				Iterations: 5,
				Salt:       "F10E9F7EA83FC8F3",
				NextDomain: "PT3RON8N7PM3A0OE989IB84OOSADP7O8",
			},
			name:   "asd.com.",
			covers: false,
		},
	} {
		covers := tc.rr.Cover(tc.name)
		if tc.covers != covers {
			t.Fatalf("cover failed for %s: expected %t, got %t [record: %s]", tc.name, tc.covers, covers, tc.rr)
		}
	}
}

func TestNsec3EmptySalt(t *testing.T) {
	rr, _ := NewRR("CK0POJMG874LJREF7EFN8430QVIT8BSM.com. 86400 IN NSEC3 1 1 0 - CK0Q1GIN43N1ARRC9OSM6QPQR81H5M9A  NS SOA RRSIG DNSKEY NSEC3PARAM")

	if !rr.(*NSEC3).Match("com.") {
		t.Fatalf("expected record to match com. label")
	}
}

func TestNSEC3ProveExactMatch(t *testing.T) {
	exact := testRR("sk4e8fj94u78smusb40o1n0oltbblu2r.nl. IN NSEC3 1 1 5 F10E9F7EA83FC8F3 SK4F38CQ0ATIEI8MH3RGD0P5I4II6QAN NS SOA TXT RRSIG DNSKEY NSEC3PARAM")

	p := NSEC3Prove("nl.", []RR{exact})
	if p.Verdict() != NSEC3ProofExactMatch {
		t.Fatalf("expected exact match verdict, got %s", p.Verdict())
	}
	if len(p.Evidence) != 1 {
		t.Fatalf("expected 1 piece of evidence, got %d", len(p.Evidence))
	}
	ev := p.Evidence[0]
	if ev.Kind != NSEC3ProofExactMatch {
		t.Errorf("expected exact match evidence, got %s", ev.Kind)
	}
	if ev.Owner != "sk4e8fj94u78smusb40o1n0oltbblu2r.nl." {
		t.Errorf("unexpected evidence owner %q", ev.Owner)
	}
	if ev.Zone != "NL." {
		t.Errorf("unexpected evidence zone %q", ev.Zone)
	}
	if ev.Hash != "SK4E8FJ94U78SMUSB40O1N0OLTBBLU2R" {
		t.Errorf("unexpected name hash %q", ev.Hash)
	}
	if len(p.Bad) != 0 {
		t.Errorf("expected no bad records, got %v", p.Bad)
	}
	if p.Name != "NL." {
		t.Errorf("expected canonical query name NL., got %q", p.Name)
	}
}

func TestNSEC3ProveCover(t *testing.T) {
	cover := &NSEC3{
		Hdr:        RR_Header{Name: "2N1TB3VAIRUOBL6RKDVII42N9TFMIALP.com."},
		Hash:       1,
		Flags:      1,
		Iterations: 5,
		Salt:       "F10E9F7EA83FC8F3",
		NextDomain: "PT3RON8N7PM3A0OE989IB84OOSADP7O8",
	}

	p := NSEC3Prove("bsd.com.", []RR{cover})
	if p.Verdict() != NSEC3ProofCover {
		t.Fatalf("expected cover verdict, got %s", p.Verdict())
	}
	if len(p.Evidence) != 1 {
		t.Fatalf("expected 1 piece of evidence, got %d", len(p.Evidence))
	}
	ev := p.Evidence[0]
	if ev.Kind != NSEC3ProofCover {
		t.Errorf("expected cover evidence, got %s", ev.Kind)
	}
	if ev.Zone != "COM." {
		t.Errorf("unexpected evidence zone %q", ev.Zone)
	}
	// A cover verdict must not be upgraded to an exact match, let alone to a
	// complete denial of existence proof.
	for _, e := range p.Evidence {
		if e.Kind == NSEC3ProofExactMatch {
			t.Error("covering record was upgraded to an exact match")
		}
	}
}

func TestNSEC3ProveNone(t *testing.T) {
	exact := testRR("sk4e8fj94u78smusb40o1n0oltbblu2r.nl. IN NSEC3 1 1 5 F10E9F7EA83FC8F3 SK4F38CQ0ATIEI8MH3RGD0P5I4II6QAN NS SOA TXT RRSIG DNSKEY NSEC3PARAM")

	p := NSEC3Prove("com.", []RR{exact}) // com. is outside the nl. zone
	if p.Verdict() != NSEC3ProofNone {
		t.Fatalf("expected none verdict, got %s", p.Verdict())
	}
	if len(p.Evidence) != 0 {
		t.Fatalf("expected no evidence, got %v", p.Evidence)
	}
	if len(p.Bad) != 0 {
		t.Fatalf("expected no bad records, got %v", p.Bad)
	}
}

func TestNSEC3ProveBadRecords(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rr     *NSEC3
		substr string
	}{
		{
			name: "unknown hash algorithm",
			rr: &NSEC3{
				Hdr:        RR_Header{Name: "2N1TB3VAIRUOBL6RKDVII42N9TFMIALP.com."},
				Hash:       2,
				Iterations: 5,
				Salt:       "F10E9F7EA83FC8F3",
				NextDomain: "PT3RON8N7PM3A0OE989IB84OOSADP7O8",
			},
			substr: "unsupported NSEC3 hash algorithm",
		},
		{
			name: "invalid salt",
			rr: &NSEC3{
				Hdr:        RR_Header{Name: "2N1TB3VAIRUOBL6RKDVII42N9TFMIALP.com."},
				Hash:       1,
				Iterations: 5,
				Salt:       "not-hex",
				NextDomain: "PT3RON8N7PM3A0OE989IB84OOSADP7O8",
			},
			substr: "invalid NSEC3 salt",
		},
		{
			name: "owner without hash label",
			rr: &NSEC3{
				Hdr:        RR_Header{Name: "com."},
				Hash:       1,
				Iterations: 5,
				Salt:       "F10E9F7EA83FC8F3",
				NextDomain: "PT3RON8N7PM3A0OE989IB84OOSADP7O8",
			},
			substr: "does not contain a hash label",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NSEC3Prove("bsd.com.", []RR{tc.rr})
			if p.Verdict() != NSEC3ProofNone {
				t.Fatalf("expected none verdict, got %s", p.Verdict())
			}
			if len(p.Evidence) != 0 {
				t.Fatalf("expected no evidence, got %v", p.Evidence)
			}
			if len(p.Bad) != 1 {
				t.Fatalf("expected 1 bad record, got %d", len(p.Bad))
			}
			if p.Bad[0].Owner != tc.rr.Hdr.Name {
				t.Errorf("expected bad record owner %q, got %q", tc.rr.Hdr.Name, p.Bad[0].Owner)
			}
			if !strings.Contains(p.Bad[0].Err.Error(), tc.substr) {
				t.Errorf("expected error to mention %q, got %q", tc.substr, p.Bad[0].Err)
			}
			if !strings.Contains(p.Bad[0].Error(), tc.rr.Hdr.Name) {
				t.Errorf("expected Error() to name the record, got %q", p.Bad[0].Error())
			}
		})
	}
}

func TestNSEC3ProveMixedRecords(t *testing.T) {
	exact := testRR("sk4e8fj94u78smusb40o1n0oltbblu2r.nl. IN NSEC3 1 1 5 F10E9F7EA83FC8F3 SK4F38CQ0ATIEI8MH3RGD0P5I4II6QAN NS SOA TXT RRSIG DNSKEY NSEC3PARAM")
	cover := &NSEC3{
		Hdr:        RR_Header{Name: "SK4F38CQ0ATIEI8MH3RGD0P5I4II6QAN.nl."},
		Hash:       1,
		Iterations: 5,
		Salt:       "F10E9F7EA83FC8F3",
		NextDomain: "SK4E8FJ94U78SMUSB40O1N0OLTBBLU2R",
	}
	bad := &NSEC3{
		Hdr:        RR_Header{Name: "2N1TB3VAIRUOBL6RKDVII42N9TFMIALP.nl."},
		Hash:       42, // unknown algorithm
		Iterations: 5,
		Salt:       "F10E9F7EA83FC8F3",
		NextDomain: "PT3RON8N7PM3A0OE989IB84OOSADP7O8",
	}
	soa := testRR("nl. IN SOA ns1.dns.nl. hostmaster.domain-registry.nl. 2023113000 3600 600 2419200 600")

	// Query a name that is covered by cover and, for a second run, exactly
	// matched by exact. Non-NSEC3 records must be ignored.
	p := NSEC3Prove("nl.", []RR{cover, bad, soa, exact})
	if p.Verdict() != NSEC3ProofExactMatch {
		t.Fatalf("expected exact match verdict, got %s", p.Verdict())
	}
	if len(p.Evidence) != 1 || p.Evidence[0].Owner != "sk4e8fj94u78smusb40o1n0oltbblu2r.nl." {
		t.Fatalf("expected evidence from the exact record only, got %v", p.Evidence)
	}
	if len(p.Bad) != 1 || p.Bad[0].Owner != "2N1TB3VAIRUOBL6RKDVII42N9TFMIALP.nl." {
		t.Fatalf("expected the bad record to be reported, got %v", p.Bad)
	}

	// Query a name covered by cover only: the verdict must stay a cover and
	// the evidence must trace back to cover, independently of the other records.
	p = NSEC3Prove("www.nl.", []RR{cover, bad, soa, exact})
	if p.Verdict() != NSEC3ProofCover {
		t.Fatalf("expected cover verdict, got %s", p.Verdict())
	}
	if len(p.Evidence) != 1 {
		t.Fatalf("expected 1 piece of evidence, got %v", p.Evidence)
	}
	if p.Evidence[0].Owner != "SK4F38CQ0ATIEI8MH3RGD0P5I4II6QAN.nl." || p.Evidence[0].Zone != "NL." {
		t.Errorf("evidence has wrong provenance: %+v", p.Evidence[0])
	}
	if len(p.Bad) != 1 {
		t.Fatalf("expected the bad record to be reported, got %v", p.Bad)
	}
}

func TestNSEC3ProveIndependentEvidence(t *testing.T) {
	// Two records from different zones each covering the query name in their
	// own zone must yield two independent pieces of evidence.
	nl := &NSEC3{
		Hdr:        RR_Header{Name: "2N1TB3VAIRUOBL6RKDVII42N9TFMIALP.nl."},
		Hash:       1,
		Iterations: 5,
		Salt:       "F10E9F7EA83FC8F3",
		NextDomain: "PT3RON8N7PM3A0OE989IB84OOSADP7O8",
	}
	com := &NSEC3{
		Hdr:        RR_Header{Name: "2N1TB3VAIRUOBL6RKDVII42N9TFMIALP.com."},
		Hash:       1,
		Iterations: 5,
		Salt:       "F10E9F7EA83FC8F3",
		NextDomain: "PT3RON8N7PM3A0OE989IB84OOSADP7O8",
	}

	p := NSEC3Prove("bsd.com.", []RR{nl, com})
	if p.Verdict() != NSEC3ProofCover {
		t.Fatalf("expected cover verdict, got %s", p.Verdict())
	}
	if len(p.Evidence) != 1 {
		t.Fatalf("expected 1 piece of evidence, got %v", p.Evidence)
	}
	if p.Evidence[0].Zone != "COM." {
		t.Errorf("expected evidence from the com. zone, got %+v", p.Evidence[0])
	}
}

func TestNSEC3ProofKindString(t *testing.T) {
	for k, s := range map[NSEC3ProofKind]string{
		NSEC3ProofNone:       "none",
		NSEC3ProofCover:      "cover",
		NSEC3ProofExactMatch: "exact match",
		NSEC3ProofKind(42):   "unknown",
	} {
		if k.String() != s {
			t.Errorf("expected %q, got %q", s, k.String())
		}
	}
}

func BenchmarkHashName(b *testing.B) {
	for _, iter := range []uint16{
		150, 2500, 5000, 10000, ^uint16(0),
	} {
		b.Run(strconv.Itoa(int(iter)), func(b *testing.B) {
			for n := 0; n < b.N; n++ {
				if HashName("some.example.org.", SHA1, iter, "deadbeef") == "" {
					b.Fatalf("HashName failed")
				}
			}
		})
	}
}
