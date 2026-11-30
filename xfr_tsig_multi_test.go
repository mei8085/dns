package dns

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// xfrTsigKeyName is the only TSIG key name used by the multi-message transfer
// tests below. The matching secret already exists as package-local test
// material in tsigSecret (see xfr_test.go): the scripted server signs with it
// and the transfer client verifies with it, so no external key store or network
// service is involved.
const xfrTsigKeyName = "axfr."

// xfrTsigProvider returns the local TsigProvider shared by the scripted
// server and the transfer client in these tests.
func xfrTsigProvider() TsigProvider {
	return tsigSecretProvider(tsigSecret)
}

// writeTCPMessage frames msg with its two-octet DNS/TCP length prefix and
// writes it to conn.
func writeTCPMessage(conn net.Conn, msg []byte) error {
	length := make([]byte, 2)
	binary.BigEndian.PutUint16(length, uint16(len(msg)))
	if _, err := conn.Write(length); err != nil {
		return err
	}
	_, err := conn.Write(msg)
	return err
}

// signedXfrMsg builds one AXFR response message carrying answer and returns
// it packed on the wire together with the TSIG MAC it was signed with.
//
// requestMAC is the MAC of the preceding signed message (for the first
// response this is the request's own MAC, as Transfer.WriteMsg arranges on the
// client side): it is folded into the MAC input as required by RFC 2845
// section 4.4, which is what binds each message to the authentication history
// before it. timersOnly must be false only for the first response of a
// transfer; every subsequent message is authenticated from its timers and the
// prior MAC.
func signedXfrMsg(q *Msg, answer []RR, requestMAC string, timersOnly bool) ([]byte, string, error) {
	r := new(Msg)
	r.SetReply(q)
	r.Authoritative = true
	r.Answer = append(r.Answer, answer...)
	r.SetTsig(xfrTsigKeyName, HmacSHA256, 300, time.Now().Unix())

	return TsigGenerateWithProvider(r, xfrTsigProvider(), requestMAC, timersOnly)
}

// signedXfrReplyStream signs the four-record AXFR test zone (SOA, A, MX, SOA)
// as one TSIG message per record. The first message is signed with the
// request MAC and full TSIG variables; every later message uses timers-only
// with the previous message's MAC, exactly as Transfer.Out and a conforming
// server would produce.
func signedXfrReplyStream(q *Msg) ([][]byte, error) {
	requestMAC := ""
	if ts := q.IsTsig(); ts != nil {
		requestMAC = ts.MAC
	}

	msgs := make([][]byte, len(xfrTestData))
	for i, rr := range xfrTestData {
		wire, mac, err := signedXfrMsg(q, []RR{rr}, requestMAC, i != 0)
		if err != nil {
			return nil, err
		}
		msgs[i] = wire
		requestMAC = mac
	}
	return msgs, nil
}

// xfrReplyPlan produces the exact wire bytes the scripted server sends in
// response to the single request it accepts. Returning a plan rather than
// pre-built messages lets the server sign against the request that the client
// actually sent (message id, original id and request MAC all matter to TSIG).
type xfrReplyPlan func(q *Msg) ([][]byte, error)

// scriptedTsigXfrServer accepts one local TCP connection, reads one AXFR
// request, asks plan for the reply stream and writes the replies as a
// length-prefixed DNS/TCP stream. The caller decides exactly which bytes each
// message consists of, so a test can tamper with content, break the MAC chain
// or drop a TSIG while every well-formed message is still signed through the
// production TsigGenerateWithProvider path.
//
// The returned channel receives any error from constructing the replies; it is
// buffered so the server goroutine never blocks. Write errors after the client
// rejects a message are expected and simply end the goroutine.
func scriptedTsigXfrServer(t *testing.T, plan xfrReplyPlan) (string, <-chan error) {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %s", err)
	}
	t.Cleanup(func() { l.Close() })

	planErr := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return // listener closed by test cleanup
		}
		defer conn.Close()

		var length uint16
		if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
			return
		}
		req := make([]byte, length)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		q := new(Msg)
		if err := q.Unpack(req); err != nil {
			planErr <- err
			return
		}

		replies, err := plan(q)
		if err != nil {
			planErr <- err
			return
		}
		for _, reply := range replies {
			if err := writeTCPMessage(conn, reply); err != nil {
				return // client went away, e.g. after rejecting an earlier message
			}
		}
	}()

	return l.Addr().String(), planErr
}

// tamperAnswerRR repacks reply with replacement in its answer section while
// keeping the original (now stale) TSIG record attached. Because the TSIG MAC
// is computed over the original answer bytes, any content change makes
// verification fail on this exact message; the wire length must not change so
// the TCP framing and every other byte stay identical.
func tamperAnswerRR(reply []byte, replacement RR) ([]byte, error) {
	m := new(Msg)
	if err := m.Unpack(reply); err != nil {
		return nil, err
	}
	if m.IsTsig() == nil {
		return nil, errors.New("test setup: tampered message is expected to carry a TSIG")
	}
	if len(m.Answer) != 1 {
		return nil, errors.New("test setup: expected one answer RR")
	}
	m.Answer = []RR{replacement}

	// Pack with the original TSIG (including its stale MAC) still attached and
	// without regenerating it, so the signature no longer matches the content.
	wire, err := m.Pack()
	if err != nil {
		return nil, err
	}
	if len(wire) != len(reply) {
		return nil, errors.New("tampering changed wire length; TCP framing would shift")
	}
	return wire, nil
}

// stripMessageTSIG repacks reply with its TSIG record removed, simulating a
// message in the middle of the transfer that arrives unsigned.
func stripMessageTSIG(reply []byte) ([]byte, error) {
	m := new(Msg)
	if err := m.Unpack(reply); err != nil {
		return nil, err
	}
	if m.IsTsig() == nil {
		return nil, errors.New("test setup: message is expected to carry a TSIG")
	}
	m.Extra = m.Extra[:len(m.Extra)-1]
	return m.Pack()
}

// newTsigXfrQuery builds the signed AXFR request used by the transfer client.
func newTsigXfrQuery() *Msg {
	m := new(Msg)
	m.SetAxfr("miek.nl.")
	m.SetTsig(xfrTsigKeyName, HmacSHA256, 300, time.Now().Unix())
	return m
}

// newSignedTransfer dials through a Transfer that verifies with the local
// TSIG secret.
func newSignedTransfer() *Transfer {
	return &Transfer{
		TsigSecret:  tsigSecret,
		ReadTimeout: 5 * time.Second,
	}
}

// envelopeErrors summarizes a transfer's per-envelope errors for failure messages.
func envelopeErrors(envelopes []*Envelope) []error {
	errs := make([]error, len(envelopes))
	for i, env := range envelopes {
		errs[i] = env.Error
	}
	return errs
}

// drainTransfer reads every envelope of an incoming transfer until the channel
// is closed and returns the envelopes in delivery order.
func drainTransfer(t *testing.T, tr *Transfer, q *Msg, addr string) []*Envelope {
	t.Helper()

	c, err := tr.In(q, addr)
	if err != nil {
		t.Fatalf("transfer In: %s", err)
	}
	var envelopes []*Envelope
	for env := range c {
		envelopes = append(envelopes, env)
	}
	return envelopes
}

// TestMultiMessageTsigXfrHappyPath checks that a correctly signed multi-message
// AXFR keeps both the content/order integrity and the request-to-response MAC
// chain intact: every envelope is delivered without error and the reassembled
// zone is exactly the original record sequence, including both SOA records.
func TestMultiMessageTsigXfrHappyPath(t *testing.T) {
	addr, planErr := scriptedTsigXfrServer(t, func(q *Msg) ([][]byte, error) {
		replies, err := signedXfrReplyStream(q)
		return replies, err
	})

	envelopes := drainTransfer(t, newSignedTransfer(), newTsigXfrQuery(), addr)
	select {
	case err := <-planErr:
		t.Fatalf("server reply plan: %s", err)
	default:
	}

	if len(envelopes) != len(xfrTestData) {
		t.Fatalf("expected %d delivered envelopes, got %d: %v",
			len(xfrTestData), len(envelopes), envelopeErrors(envelopes))
	}
	var delivered []RR
	for i, env := range envelopes {
		if env.Error != nil {
			t.Fatalf("envelope %d: unexpected error %v", i, env.Error)
		}
		if len(env.RR) != 1 {
			t.Fatalf("envelope %d: expected one RR, got %d", i, len(env.RR))
		}
		delivered = append(delivered, env.RR...)
	}
	if len(delivered) != len(xfrTestData) {
		t.Fatalf("expected %d records delivered in order, got %d", len(xfrTestData), len(delivered))
	}
	for i, rr := range delivered {
		if !IsDuplicate(rr, xfrTestData[i]) {
			t.Fatalf("record %d mismatch: expected %v, got %v", i, xfrTestData[i], rr)
		}
	}
}

// TestMultiMessageTsigXfrFailures pins the authentication contract for a
// transfer whose later messages do not authenticate. In every scenario the
// failure must be attributed to the message at its real position, the failed
// message must not be delivered as trusted data (its envelope carries a nil RR
// set and the error), and no later message may mask it by being delivered
// afterwards.
func TestMultiMessageTsigXfrFailures(t *testing.T) {
	// Equal-length replacements: only fixed-width rdata changes, so the wire
	// length (and therefore the TCP framing) stays identical.
	tamperedA := *xfrA.(*A)
	tamperedA.A = net.IPv4(10, 0, 0, 2).To4()
	tamperedSOA := *xfrSoa.(*SOA)
	tamperedSOA.Serial++

	// A bogus prior MAC severs the binding to the authenticated history the
	// client holds without changing any record content.
	const bogusMAC = "00112233445566778899aabbccddeeff"

	tests := []struct {
		name          string
		plan          xfrReplyPlan
		wantErr       error
		wantErrAt     int // zero-based envelope index that must fail
		wantEnvelopes int // envelopes up to and including the failure
	}{
		{
			name: "content-tampered-second-message",
			plan: func(q *Msg) ([][]byte, error) {
				replies, err := signedXfrReplyStream(q)
				if err != nil {
					return nil, err
				}
				replies[1], err = tamperAnswerRR(replies[1], &tamperedA)
				return replies, err
			},
			wantErr:       ErrSig,
			wantErrAt:     1,
			wantEnvelopes: 2, // first SOA delivered, then the failure ends the transfer
		},
		{
			name: "broken-mac-chain-third-message",
			plan: func(q *Msg) ([][]byte, error) {
				replies, err := signedXfrReplyStream(q)
				if err != nil {
					return nil, err
				}
				// Re-sign with a bogus prior MAC; the client still holds the
				// real MAC from the preceding message, so verification fails
				// at message three only.
				replies[2], _, err = signedXfrMsg(q, []RR{xfrMX}, bogusMAC, true)
				return replies, err
			},
			wantErr:       ErrSig,
			wantErrAt:     2,
			wantEnvelopes: 3,
		},
		{
			name: "content-tampered-last-message",
			plan: func(q *Msg) ([][]byte, error) {
				replies, err := signedXfrReplyStream(q)
				if err != nil {
					return nil, err
				}
				replies[3], err = tamperAnswerRR(replies[3], &tamperedSOA)
				return replies, err
			},
			wantErr:       ErrSig,
			wantErrAt:     3,
			wantEnvelopes: 4,
		},
		{
			name: "unsigned-second-message",
			plan: func(q *Msg) ([][]byte, error) {
				replies, err := signedXfrReplyStream(q)
				if err != nil {
					return nil, err
				}
				replies[1], err = stripMessageTSIG(replies[1])
				return replies, err
			},
			wantErr:       ErrNoSig,
			wantErrAt:     1,
			wantEnvelopes: 2,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			addr, planErr := scriptedTsigXfrServer(t, tc.plan)
			envelopes := drainTransfer(t, newSignedTransfer(), newTsigXfrQuery(), addr)
			select {
			case err := <-planErr:
				t.Fatalf("server reply plan: %s", err)
			default:
			}

			if len(envelopes) != tc.wantEnvelopes {
				t.Fatalf("expected %d envelopes up to and including the failure, got %d",
					tc.wantEnvelopes, len(envelopes))
			}

			// Everything before the failing position must remain a clean,
			// authenticated delivery: the earlier history is still trustworthy.
			for i := 0; i < tc.wantErrAt; i++ {
				if envelopes[i].Error != nil {
					t.Fatalf("envelope %d before the failure unexpectedly carries error %v",
						i, envelopes[i].Error)
				}
				if len(envelopes[i].RR) == 0 {
					t.Fatalf("envelope %d before the failure carries no records", i)
				}
			}

			failed := envelopes[tc.wantErrAt]
			if !errors.Is(failed.Error, tc.wantErr) {
				t.Fatalf("envelope %d: expected error %v, got %v", tc.wantErrAt, tc.wantErr, failed.Error)
			}
			if failed.RR != nil {
				t.Fatalf("envelope %d failed authentication but its records were delivered: %v",
					tc.wantErrAt, failed.RR)
			}

			// Nothing may follow the failure: a later message must not be able
			// to overwrite or mask the authentication error.
			if len(envelopes) != tc.wantErrAt+1 {
				t.Fatalf("envelopes arrived after the failure at %d: %d total",
					tc.wantErrAt, len(envelopes))
			}
		})
	}
}

// TestMultiMessageTsigXfrMacChainBindsHistory proves the binding to the prior
// authentication value rather than merely to per-message content. Two transfers
// serve byte-identical record content. In the second one the server signs every
// response after the first with an empty prior MAC instead of the real chain.
// Even though no record content changes, the second message must fail because
// its MAC no longer binds to the authenticated history the client holds.
func TestMultiMessageTsigXfrMacChainBindsHistory(t *testing.T) {
	// Baseline: a correctly chained transfer succeeds end to end.
	goodAddr, goodPlanErr := scriptedTsigXfrServer(t, func(q *Msg) ([][]byte, error) {
		replies, err := signedXfrReplyStream(q)
		return replies, err
	})
	goodEnvelopes := drainTransfer(t, newSignedTransfer(), newTsigXfrQuery(), goodAddr)
	select {
	case err := <-goodPlanErr:
		t.Fatalf("server reply plan: %s", err)
	default:
	}
	for i, env := range goodEnvelopes {
		if env.Error != nil {
			t.Fatalf("chained transfer: envelope %d unexpectedly failed: %v", i, env.Error)
		}
	}

	// Same content, but every response after the first is signed with an empty
	// request MAC, severing the chain. The first response is still valid (it
	// binds to the request MAC); the second one must already be rejected.
	brokenAddr, brokenPlanErr := scriptedTsigXfrServer(t, func(q *Msg) ([][]byte, error) {
		base, err := signedXfrReplyStream(q)
		if err != nil {
			return nil, err
		}
		broken := make([][]byte, len(xfrTestData))
		broken[0] = base[0]
		for i := 1; i < len(xfrTestData); i++ {
			wire, _, err := signedXfrMsg(q, []RR{xfrTestData[i]}, "", true)
			if err != nil {
				return nil, err
			}
			broken[i] = wire
		}
		return broken, nil
	})
	brokenEnvelopes := drainTransfer(t, newSignedTransfer(), newTsigXfrQuery(), brokenAddr)
	select {
	case err := <-brokenPlanErr:
		t.Fatalf("server reply plan: %s", err)
	default:
	}

	if len(brokenEnvelopes) != 2 {
		t.Fatalf("expected transfer to stop at the second message, got %d envelopes",
			len(brokenEnvelopes))
	}
	if brokenEnvelopes[0].Error != nil {
		t.Fatalf("first message should still authenticate, got %v", brokenEnvelopes[0].Error)
	}
	if !errors.Is(brokenEnvelopes[1].Error, ErrSig) {
		t.Fatalf("expected unchained second message to fail with %v, got %v",
			ErrSig, brokenEnvelopes[1].Error)
	}
	if brokenEnvelopes[1].RR != nil {
		t.Fatalf("unchained message records must not be delivered, got %v", brokenEnvelopes[1].RR)
	}
}
