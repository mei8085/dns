package dns

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func newTsig(algo string) *Msg {
	m := new(Msg)
	m.SetQuestion("example.org.", TypeA)
	m.SetTsig("example.", algo, 300, time.Now().Unix())
	return m
}

func TestTsig(t *testing.T) {
	m := newTsig(HmacSHA256)
	buf, _, err := TsigGenerate(m, "pRZgBrBvI4NAHZYhxmhs/Q==", "", false)
	if err != nil {
		t.Fatal(err)
	}
	err = TsigVerify(buf, "pRZgBrBvI4NAHZYhxmhs/Q==", "", false)
	if err != nil {
		t.Fatal(err)
	}

	// TSIG accounts for ID substitution. This means if the message ID is
	// changed by a forwarder, we should still be able to verify the TSIG.
	m = newTsig(HmacSHA256)
	buf, _, err = TsigGenerate(m, "pRZgBrBvI4NAHZYhxmhs/Q==", "", false)
	if err != nil {
		t.Fatal(err)
	}

	binary.BigEndian.PutUint16(buf[0:2], 42)
	err = TsigVerify(buf, "pRZgBrBvI4NAHZYhxmhs/Q==", "", false)
	if err != nil {
		t.Fatal(err)
	}
}

func TestTsigCase(t *testing.T) {
	m := newTsig(strings.ToUpper(HmacSHA256))
	buf, _, err := TsigGenerate(m, "pRZgBrBvI4NAHZYhxmhs/Q==", "", false)
	if err != nil {
		t.Fatal(err)
	}
	err = TsigVerify(buf, "pRZgBrBvI4NAHZYhxmhs/Q==", "", false)
	if err != nil {
		t.Fatal(err)
	}
}

func TestTsigErrorResponse(t *testing.T) {
	for _, rcode := range []uint16{RcodeBadSig, RcodeBadKey} {
		m := newTsig(strings.ToUpper(HmacSHA256))
		m.IsTsig().Error = rcode
		buf, _, err := TsigGenerate(m, "pRZgBrBvI4NAHZYhxmhs/Q==", "", false)
		if err != nil {
			t.Fatal(err)
		}

		err = m.Unpack(buf)
		if err != nil {
			t.Fatal(err)
		}

		mTsig := m.IsTsig()
		if mTsig.MAC != "" {
			t.Error("Expected empty MAC")
		}
		if mTsig.MACSize != 0 {
			t.Error("Expected 0 MACSize")
		}
		if mTsig.TimeSigned != 0 {
			t.Errorf("Expected TimeSigned to be 0, got %v", mTsig.TimeSigned)
		}
	}
}

func TestTsigBadTimeResponse(t *testing.T) {
	clientTime := uint64(time.Now().Unix()) - 3600
	m := newTsig(strings.ToUpper(HmacSHA256))
	m.IsTsig().Error = RcodeBadTime
	m.IsTsig().TimeSigned = clientTime

	buf, _, err := TsigGenerate(m, "pRZgBrBvI4NAHZYhxmhs/Q==", "", false)
	if err != nil {
		t.Fatal(err)
	}

	err = m.Unpack(buf)
	if err != nil {
		t.Fatal(err)
	}

	mTsig := m.IsTsig()
	if mTsig.MAC == "" {
		t.Error("Expected non-empty MAC")
	}
	if int(mTsig.MACSize) != len(mTsig.MAC)/2 {
		t.Errorf("Expected MACSize %v, got %v", len(mTsig.MAC)/2, mTsig.MACSize)
	}

	if mTsig.TimeSigned != clientTime {
		t.Errorf("Expected TimeSigned %v to be retained, got %v", clientTime, mTsig.TimeSigned)
	}
}

// badTimeFixture is a signed request plus the MAC it was signed with, used to
// build BADTIME responses that are authenticated against a real request.
type badTimeFixture struct {
	secret      string
	requestMAC  string
	clientTime  uint64
	keyName     string
	fudge       uint16
	requestWire []byte
	request     *Msg
}

// newBadTimeFixture builds a signed request whose MAC will be used as the
// request MAC of the BADTIME responses constructed by response.
func newBadTimeFixture(t *testing.T) *badTimeFixture {
	t.Helper()
	f := &badTimeFixture{
		secret:     "pRZgBrBvI4NAHZYhxmhs/Q==",
		clientTime: uint64(time.Now().Unix()) - 3600, // client clock an hour behind
		keyName:    "example.",
		fudge:      300,
	}
	f.request = new(Msg)
	f.request.SetQuestion("example.org.", TypeA)
	f.request.SetTsig(f.keyName, HmacSHA256, f.fudge, int64(f.clientTime))

	wire, mac, err := TsigGenerate(f.request, f.secret, "", false)
	if err != nil {
		t.Fatalf("sign request: %v", err)
	}
	f.requestWire, f.requestMAC = wire, mac
	return f
}

// response builds and signs a BADTIME reply to the fixture request. serverTime
// is placed in Other Data as the 48-bit time; timeSigned is echoed in Time
// Signed. A timeSigned of 0 means "echo the client time", as RFC 8945 requires.
func (f *badTimeFixture) response(t *testing.T, serverTime uint64, otherData []byte, timeSigned uint64, sign bool) []byte {
	t.Helper()
	m := new(Msg)
	m.SetReply(f.request)
	m.Rcode = RcodeNotAuth
	m.Question = f.request.Question
	if timeSigned == 0 {
		timeSigned = f.clientTime
	}
	m.SetTsig(f.keyName, HmacSHA256, f.fudge, int64(timeSigned))
	ts := m.IsTsig()
	ts.Error = RcodeBadTime
	ts.OtherLen = uint16(len(otherData))
	ts.OtherData = hex.EncodeToString(otherData)

	if !sign {
		wire, err := m.Pack()
		if err != nil {
			t.Fatalf("pack unsigned BADTIME: %v", err)
		}
		return wire
	}
	wire, _, err := TsigGenerate(m, f.secret, f.requestMAC, false)
	if err != nil {
		t.Fatalf("sign BADTIME: %v", err)
	}
	return wire
}

// time48 encodes t as the 6-octet Other Data value used by BADTIME.
func time48(t uint64) []byte {
	return []byte{byte(t >> 40), byte(t >> 32), byte(t >> 24), byte(t >> 16), byte(t >> 8), byte(t)}
}

// TestTsigBadTimeAuthenticated checks that a correctly signed BADTIME response
// yields the server time, bound to the request MAC, while the local clock is
// not consulted beyond the ordinary time window check.
func TestTsigBadTimeAuthenticated(t *testing.T) {
	f := newBadTimeFixture(t)
	serverTime := uint64(time.Now().Unix())
	wire := f.response(t, serverTime, time48(serverTime), 0, true)

	bt, err := TsigBadTime(wire, f.secret, f.requestMAC)
	if err != nil {
		t.Fatalf("TsigBadTime: %v", err)
	}
	if got, want := bt.ServerTime.Unix(), int64(serverTime); got != want {
		t.Errorf("ServerTime = %d, want %d", got, want)
	}
	if got, want := bt.ClientTime.Unix(), int64(f.clientTime); got != want {
		t.Errorf("ClientTime = %d, want %d", got, want)
	}
	if bt.Fudge != f.fudge {
		t.Errorf("Fudge = %d, want %d", bt.Fudge, f.fudge)
	}
	if bt.KeyName != f.keyName {
		t.Errorf("KeyName = %q, want %q", bt.KeyName, f.keyName)
	}
	if bt.RequestMAC != f.requestMAC {
		t.Errorf("RequestMAC = %q, want the request MAC", bt.RequestMAC)
	}
	if bt.ResponseMAC == "" {
		t.Error("ResponseMAC is empty")
	}
	if !errors.Is(bt, ErrBadTime) {
		t.Errorf("errors.Is(*BadTime, ErrBadTime) = false")
	}
	if !errors.Is(bt, ErrAuth) {
		t.Errorf("errors.Is(*BadTime, ErrAuth) = false; a BADTIME response is still an authentication failure")
	}
	if errors.Is(bt, ErrTime) {
		t.Errorf("errors.Is(*BadTime, ErrTime) = true; authenticated clock skew must be distinguishable from a generic time error")
	}

	// The diagnostic time must never feed back into the clock: the fixture
	// client time is still an hour behind after the call.
	if now := uint64(time.Now().Unix()); now-f.clientTime < 3000 {
		t.Errorf("client clock was changed: now=%d, clientTime=%d", now, f.clientTime)
	}
}

// TestTsigBadTimeUntrusted checks that no server time is handed out unless the
// response is authenticated and bound to this request. Each failure keeps its
// own cause, so clock skew is distinguishable from other authentication
// failures.
func TestTsigBadTimeUntrusted(t *testing.T) {
	f := newBadTimeFixture(t)
	serverTime := uint64(time.Now().Unix())

	// A response signed with a different request MAC than the one supplied
	// fails the MAC check; the reported time must not be trusted.
	otherMAC := strings.Repeat("ab", 32)
	wireOtherMAC, _, err := TsigGenerate(func() *Msg {
		m := new(Msg)
		m.SetReply(f.request)
		m.Rcode = RcodeNotAuth
		m.Question = f.request.Question
		m.SetTsig(f.keyName, HmacSHA256, f.fudge, int64(f.clientTime))
		ts := m.IsTsig()
		ts.Error = RcodeBadTime
		ts.OtherLen = 6
		ts.OtherData = hex.EncodeToString(time48(serverTime))
		return m
	}(), f.secret, otherMAC, false)
	if err != nil {
		t.Fatal(err)
	}

	// A response whose Other Data is not 6 octets cannot carry a 48-bit time.
	wireBadLen := f.response(t, serverTime, time48(serverTime)[:4], 0, true)

	// Tampering with the reported server time after signing must fail the MAC
	// check: the server time is part of the signed TSIG variables.
	wireTampered := tamperOtherData(t, f.response(t, serverTime, time48(serverTime), 0, true))

	// A normal answer is not a BADTIME response.
	normal := new(Msg)
	normal.SetReply(f.request)
	normal.Question = f.request.Question
	normal.SetTsig(f.keyName, HmacSHA256, f.fudge, int64(time.Now().Unix()))
	wireNormal, _, err := TsigGenerate(normal, f.secret, f.requestMAC, false)
	if err != nil {
		t.Fatal(err)
	}

	// A BADSIG error response is unsigned and not a BADTIME report.
	badsig := new(Msg)
	badsig.SetReply(f.request)
	badsig.Rcode = RcodeNotAuth
	badsig.Question = f.request.Question
	badsig.SetTsig(f.keyName, HmacSHA256, f.fudge, int64(f.clientTime))
	badsig.IsTsig().Error = RcodeBadSig
	wireBadSig, _, err := TsigGenerate(badsig, f.secret, f.requestMAC, false)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		wire       []byte
		requestMAC string
		wantErr    error
	}{
		{"wrong request MAC", wireOtherMAC, f.requestMAC, ErrSig},
		{"no request MAC", f.response(t, serverTime, time48(serverTime), 0, true), "", ErrBadTimeRequestMAC},
		{"unsigned response", f.response(t, serverTime, time48(serverTime), 0, false), f.requestMAC, ErrBadTimeUnsigned},
		{"other data not six octets", wireBadLen, f.requestMAC, ErrBadTimeOtherLen},
		{"tampered server time", wireTampered, f.requestMAC, ErrSig},
		{"ordinary response", wireNormal, f.requestMAC, ErrNotBadTime},
		{"BADSIG response", wireBadSig, f.requestMAC, ErrNotBadTime},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bt, err := TsigBadTime(tc.wire, f.secret, tc.requestMAC)
			if bt != nil {
				t.Fatalf("got server time %v from an untrusted response", bt.ServerTime)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if errors.Is(err, ErrBadTime) {
				t.Fatalf("untrusted error %v was reported as authenticated BADTIME", err)
			}
			// An unauthenticated BADTIME response is still an authentication
			// failure, so callers that only know ErrAuth keep working.
			if errors.Is(tc.wantErr, ErrAuth) && !errors.Is(err, ErrAuth) {
				t.Fatalf("error %v does not classify as ErrAuth", err)
			}
		})
	}
}

// tamperOtherData flips the last octet of the server time in a signed BADTIME
// response without recomputing the MAC.
func tamperOtherData(t *testing.T, wire []byte) []byte {
	t.Helper()
	m := new(Msg)
	if err := m.Unpack(wire); err != nil {
		t.Fatalf("unpack BADTIME: %v", err)
	}
	ts := m.IsTsig()
	if ts == nil || ts.OtherLen != 6 {
		t.Fatal("test setup: expected six octets of Other Data")
	}
	od, err := hex.DecodeString(ts.OtherData)
	if err != nil {
		t.Fatal(err)
	}
	od[len(od)-1] ^= 0xff
	ts.OtherData = hex.EncodeToString(od)
	m.Extra[len(m.Extra)-1] = ts
	out, err := m.Pack()
	if err != nil {
		t.Fatalf("repack tampered BADTIME: %v", err)
	}
	return out
}

// TestTsigBadTimeKeepsExistingVerifyRules pins that the existing verification
// entry points are unchanged: a BADTIME (or any NOTAUTH) response is still
// ErrAuth and an out-of-window signature is still ErrTime.
func TestTsigBadTimeKeepsExistingVerifyRules(t *testing.T) {
	f := newBadTimeFixture(t)
	serverTime := uint64(time.Now().Unix())
	wire := f.response(t, serverTime, time48(serverTime), 0, true)

	if err := TsigVerify(wire, f.secret, f.requestMAC, false); err != ErrAuth {
		t.Fatalf("TsigVerify(BADTIME response) = %v, want %v", err, ErrAuth)
	}
	_, _, err := stripTsig(wire)
	if err != ErrAuth {
		t.Fatalf("stripTsig(BADTIME response) = %v, want %v", err, ErrAuth)
	}

	// An ordinary response outside the window keeps returning ErrTime.
	// Verification mutates the buffer it is given, so every call gets its own
	// copy.
	newStale := func() []byte {
		stale := new(Msg)
		stale.SetReply(f.request)
		stale.Question = f.request.Question
		stale.SetTsig(f.keyName, HmacSHA256, 1, int64(time.Now().Unix()))
		wireStale, _, err := TsigGenerate(stale, f.secret, f.requestMAC, false)
		if err != nil {
			t.Fatal(err)
		}
		return wireStale
	}
	if err := tsigVerify(newStale(), tsigHMACProvider(f.secret), f.requestMAC, false, uint64(time.Now().Unix())+3600); err != ErrTime {
		t.Fatalf("tsigVerify(stale) = %v, want %v", err, ErrTime)
	}
	if err := tsigVerifyResponse(newStale(), tsigHMACProvider(f.secret), f.requestMAC, false, uint64(time.Now().Unix())+3600); err != ErrTime {
		t.Fatalf("tsigVerifyResponse(stale) = %v, want %v", err, ErrTime)
	}
}

// TestTsigBadTimeClientExchange exercises the client read path: a BADTIME reply
// returned by a server surfaces as a *BadTime error from Exchange, carrying
// the authenticated server time, while a regular answer still succeeds.
func TestTsigBadTimeClientExchange(t *testing.T) {
	secret := map[string]string{"test.": "so6ZGir4GPAqINNh9U5c3A=="}
	serverTime := time.Now().Add(2 * time.Hour).Unix()

	s, addr, _, err := RunLocalUDPServer(":0", func(srv *Server) { srv.TsigSecret = secret })
	if err != nil {
		t.Fatalf("unable to run test server: %v", err)
	}
	defer s.Shutdown()

	HandleFunc("badtime.example.", func(w ResponseWriter, r *Msg) {
		m := new(Msg)
		m.SetReply(r)
		m.Rcode = RcodeNotAuth
		if t := r.IsTsig(); t != nil {
			m.SetTsig(t.Hdr.Name, t.Algorithm, t.Fudge, int64(t.TimeSigned))
			ts := m.IsTsig()
			ts.Error = RcodeBadTime
			ts.OtherData = hex.EncodeToString(time48(uint64(serverTime)))
			ts.OtherLen = 6
		}
		if err := w.WriteMsg(m); err != nil {
			t.Error("WriteMsg:", err)
		}
	})
	defer HandleRemove("badtime.example.")

	HandleFunc("ok.example.", func(w ResponseWriter, r *Msg) {
		m := new(Msg)
		m.SetReply(r)
		m.SetTsig(r.IsTsig().Hdr.Name, HmacSHA256, 300, time.Now().Unix())
		if err := w.WriteMsg(m); err != nil {
			t.Error("WriteMsg:", err)
		}
	})
	defer HandleRemove("ok.example.")

	c := &Client{TsigSecret: secret}

	q := new(Msg)
	q.SetQuestion("badtime.example.", TypeA)
	q.SetTsig("test.", HmacSHA256, 300, time.Now().Unix()-3600)
	r, _, err := c.Exchange(q, addr)

	var bt *BadTime
	if !errors.As(err, &bt) {
		t.Fatalf("Exchange error = %v, want *BadTime", err)
	}
	if !errors.Is(err, ErrBadTime) {
		t.Errorf("errors.Is(err, ErrBadTime) = false")
	}
	if got := bt.ServerTime.Unix(); got != serverTime {
		t.Errorf("ServerTime = %d, want %d", got, serverTime)
	}
	if bt.RequestMAC == "" {
		t.Error("RequestMAC is empty")
	}
	if r == nil || r.Rcode != RcodeNotAuth {
		t.Errorf("response message not returned alongside the BADTIME report: %v", r)
	}

	// A normal signed answer is unaffected.
	ok := new(Msg)
	ok.SetQuestion("ok.example.", TypeA)
	ok.SetTsig("test.", HmacSHA256, 300, time.Now().Unix())
	if _, _, err := c.Exchange(ok, addr); err != nil {
		t.Fatalf("ordinary signed exchange failed: %v", err)
	}
}

// TestTsigBadTimeProvider checks the provider-based entry point matches the
// secret-based one.
func TestTsigBadTimeProvider(t *testing.T) {
	f := newBadTimeFixture(t)
	serverTime := uint64(time.Now().Unix())

	provider := tsigSecretProvider(map[string]string{f.keyName: f.secret})
	bt, err := TsigBadTimeWithProvider(f.response(t, serverTime, time48(serverTime), 0, true), provider, f.requestMAC)
	if err != nil {
		t.Fatalf("TsigBadTimeWithProvider: %v", err)
	}
	if got := bt.ServerTime.Unix(); got != int64(serverTime) {
		t.Errorf("ServerTime = %d, want %d", got, serverTime)
	}

	if _, err := TsigBadTimeWithProvider(f.response(t, serverTime, time48(serverTime), 0, true), &testProvider{}, f.requestMAC); err != errBadKey {
		t.Errorf("failing provider error = %v, want %v", err, errBadKey)
	}
}

// TestTsigBadTimeTransfer pins that the transfer read path also surfaces an
// authenticated BADTIME response as *BadTime, so an AXFR against a server with
// a drifted clock reports the server time instead of a bare authentication
// error. A well-behaved BADTIME answer is sent by a plain TCP server.
func TestTsigBadTimeTransfer(t *testing.T) {
	secret := map[string]string{"axfr.": "so6ZGir4GPAqINNh9U5c3A=="}
	serverTime := time.Now().Add(-3 * time.Hour).Unix()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()

	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		var length uint16
		if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
			return
		}
		reqWire := make([]byte, length)
		if _, err := io.ReadFull(conn, reqWire); err != nil {
			return
		}
		req := new(Msg)
		if err := req.Unpack(reqWire); err != nil {
			return
		}
		reqMAC := req.IsTsig().MAC

		reply := new(Msg)
		reply.SetReply(req)
		reply.Rcode = RcodeNotAuth
		reply.Question = req.Question
		reply.SetTsig("axfr.", HmacSHA256, 300, int64(req.IsTsig().TimeSigned))
		reply.IsTsig().Error = RcodeBadTime
		reply.IsTsig().OtherData = hex.EncodeToString(time48(uint64(serverTime)))
		reply.IsTsig().OtherLen = 6
		out, _, err := TsigGenerate(reply, secret["axfr."], reqMAC, false)
		if err != nil {
			return
		}
		lengthBuf := make([]byte, 2)
		binary.BigEndian.PutUint16(lengthBuf, uint16(len(out)))
		if _, err := conn.Write(lengthBuf); err != nil {
			return
		}
		_, _ = conn.Write(out)
	}()

	tr := &Transfer{TsigSecret: secret, ReadTimeout: 5 * time.Second}
	q := new(Msg)
	q.SetAxfr("miek.nl.")
	q.SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix()-3*3600)
	envs, err := tr.In(q, l.Addr().String())
	if err != nil {
		t.Fatalf("transfer In: %v", err)
	}
	env := <-envs

	var bt *BadTime
	if !errors.As(env.Error, &bt) {
		t.Fatalf("envelope error = %v, want *BadTime", env.Error)
	}
	if got := bt.ServerTime.Unix(); got != serverTime {
		t.Errorf("ServerTime = %d, want %d", got, serverTime)
	}
	if bt.RequestMAC == "" {
		t.Error("RequestMAC is empty")
	}
}

const (
	// A template wire-format DNS message (in hex form) containing a TSIG RR.
	// Its time signed field will be filled by tests.
	wireMsg = "c60028000001000000010001076578616d706c6503636f6d00000600010161c00c0001000100000e100004c0000201077465" +
		"73746b65790000fa00ff00000000003d0b686d61632d73686132353600" +
		"%012x" + // placeholder for the "time signed" field
		"012c00208cf23e0081d915478a182edcea7ff48ad102948e6c7ef8e887536957d1fa5616c60000000000"
	// A secret (in base64 format) with which the TSIG in wireMsg will be validated
	testSecret = "NoTCJU+DMqFWywaPyxSijrDEA/eC3nK0xi3AMEZuPVk="
	// the 'time signed' field value that would make the TSIG RR valid with testSecret
	timeSigned uint64 = 1594855491
)

func TestTsigErrors(t *testing.T) {
	// Helper shortcut to build wire-format test message.
	// TsigVerify can modify the slice, so we need to create a new one for each test case below.
	buildMsgData := func(tm uint64) []byte {
		msgData, err := hex.DecodeString(fmt.Sprintf(wireMsg, tm))
		if err != nil {
			t.Fatal(err)
		}
		return msgData
	}

	// the signature is valid but 'time signed' is too far from the "current time".
	if err := tsigVerify(buildMsgData(timeSigned), tsigHMACProvider(testSecret), "", false, timeSigned+301); err != ErrTime {
		t.Fatalf("expected an error '%v' but got '%v'", ErrTime, err)
	}
	if err := tsigVerify(buildMsgData(timeSigned), tsigHMACProvider(testSecret), "", false, timeSigned-301); err != ErrTime {
		t.Fatalf("expected an error '%v' but got '%v'", ErrTime, err)
	}

	// the signature is invalid and 'time signed' is too far.
	// the signature should be checked first, so we should see ErrSig.
	if err := tsigVerify(buildMsgData(timeSigned+301), tsigHMACProvider(testSecret), "", false, timeSigned); err != ErrSig {
		t.Fatalf("expected an error '%v' but got '%v'", ErrSig, err)
	}

	// tweak the algorithm name in the wire data, resulting in the "unknown algorithm" error.
	msgData := buildMsgData(timeSigned)
	copy(msgData[67:], "bogus")
	if err := tsigVerify(msgData, tsigHMACProvider(testSecret), "", false, timeSigned); err != ErrKeyAlg {
		t.Fatalf("expected an error '%v' but got '%v'", ErrKeyAlg, err)
	}

	// call TsigVerify with a message that doesn't contain a TSIG
	msgData, tsig, err := stripTsig(buildMsgData(timeSigned))
	if err != nil {
		t.Fatal(err)
	}
	if err := tsigVerify(msgData, tsigHMACProvider(testSecret), "", false, timeSigned); err != ErrNoSig {
		t.Fatalf("expected an error '%v' but got '%v'", ErrNoSig, err)
	}

	// replace the test TSIG with a bogus one with large "other data", which would cause overflow in TsigVerify.
	// The overflow should be caught without disruption.
	tsig.OtherData = strings.Repeat("00", 4096)
	tsig.OtherLen = uint16(len(tsig.OtherData) / 2)
	msg := new(Msg)
	if err = msg.Unpack(msgData); err != nil {
		t.Fatal(err)
	}
	msg.Extra = append(msg.Extra, tsig)
	if msgData, err = msg.Pack(); err != nil {
		t.Fatal(err)
	}
	err = tsigVerify(msgData, tsigHMACProvider(testSecret), "", false, timeSigned)
	if err == nil || !strings.Contains(err.Error(), "overflow") {
		t.Errorf("expected error to contain %q, but got %v", "overflow", err)
	}
}

// This test exercises some more corner cases for TsigGenerate.
func TestTsigGenerate(t *testing.T) {
	// This is a template TSIG to be used for signing.
	tsig := TSIG{
		Hdr:        RR_Header{Name: "testkey.", Rrtype: TypeTSIG, Class: ClassANY, Ttl: 0},
		Algorithm:  HmacSHA256,
		TimeSigned: timeSigned,
		Fudge:      300,
		OrigId:     42,
		Error:      RcodeBadTime, // use a non-0 value to make sure it's indeed used
	}

	tests := []struct {
		desc        string // test description
		requestMAC  string // request MAC to be passed to TsigGenerate (arbitrary choice)
		otherData   string // other data specified in the TSIG (arbitrary choice)
		expectedMAC string // pre-computed expected (correct) MAC in hex form
	}{
		{"with request MAC", "3684c225", "",
			"c110e3f62694755c10761dc8717462431ee34340b7c9d1eee09449150757c5b1"},
		{"no request MAC", "", "",
			"385449a425c6d52b9bf2c65c0726eefa0ad8084cdaf488f24547e686605b9610"},
		{"with other data", "3684c225", "666f6f",
			"15b91571ca80b3b410a77e2b44f8cc4f35ace22b26020138439dd94803e23b5d"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.desc, func(t *testing.T) {
			// Build TSIG for signing from the template
			testTSIG := tsig
			testTSIG.OtherLen = uint16(len(tc.otherData) / 2)
			testTSIG.OtherData = tc.otherData
			req := &Msg{
				MsgHdr:   MsgHdr{Opcode: OpcodeUpdate},
				Question: []Question{{Name: "example.com.", Qtype: TypeSOA, Qclass: ClassINET}},
				Extra:    []RR{&testTSIG},
			}

			// Call generate, and check the returned MAC against the expected value
			msgData, mac, err := TsigGenerate(req, testSecret, tc.requestMAC, false)
			if err != nil {
				t.Error(err)
			}
			if mac != tc.expectedMAC {
				t.Fatalf("MAC doesn't match: expected '%s', but got '%s'", tc.expectedMAC, mac)
			}

			// Retrieve the TSIG to be sent out, confirm the MAC in it
			_, outTSIG, err := stripTsig(msgData)
			if err != nil {
				t.Error(err)
			}
			if outTSIG.MAC != tc.expectedMAC {
				t.Fatalf("MAC doesn't match: expected '%s', but got '%s'", tc.expectedMAC, outTSIG.MAC)
			}
			// Confirm other fields of MAC.
			// RDLENGTH should be valid as stripTsig succeeded, so we exclude it from comparison
			outTSIG.MACSize = 0
			outTSIG.MAC = ""
			testTSIG.Hdr.Rdlength = outTSIG.Hdr.Rdlength
			if *outTSIG != testTSIG {
				t.Fatalf("TSIG RR doesn't match: expected '%v', but got '%v'", *outTSIG, testTSIG)
			}
		})
	}
}

func TestTSIGHMAC224And384(t *testing.T) {
	tests := []struct {
		algorithm   string // TSIG algorithm, also used as test description
		secret      string // (arbitrarily chosen) secret suitable for the algorithm in base64 format
		expectedMAC string // pre-computed expected (correct) MAC in hex form
	}{
		{HmacSHA224, "hVEkQuAqnTmBuRrT9KF1Udr91gOMGWPw9LaTtw==",
			"d6daf9ea189e48bc38f9aed63d6cc4140cdfa38a7a333ee2eefdbd31",
		},
		{HmacSHA384, "Qjer2TL2lAdpq9w6Gjs98/ClCQx/L3vtgVHCmrZ8l/oKEPjqUUMFO18gMCRwd5H4",
			"89a48936d29187870c325cbdba5ad71609bd038d0459d6010c844d659c570e881d3650e4fe7310be53ebe5178d0d1001",
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.algorithm, func(t *testing.T) {
			// Build a DNS message with TSIG for the test scenario
			tsig := TSIG{
				Hdr:        RR_Header{Name: "testkey.", Rrtype: TypeTSIG, Class: ClassANY, Ttl: 0},
				Algorithm:  tc.algorithm,
				TimeSigned: timeSigned,
				Fudge:      300,
				OrigId:     42,
			}
			req := &Msg{
				MsgHdr:   MsgHdr{Opcode: OpcodeUpdate},
				Question: []Question{{Name: "example.com.", Qtype: TypeSOA, Qclass: ClassINET}},
				Extra:    []RR{&tsig},
			}

			// Confirm both Generate and Verify recognize the algorithm and handle it correctly
			msgData, mac, err := TsigGenerate(req, tc.secret, "", false)
			if err != nil {
				t.Error(err)
			}
			if mac != tc.expectedMAC {
				t.Fatalf("MAC doesn't match: expected '%s' but got '%s'", tc.expectedMAC, mac)
			}
			if err = tsigVerify(msgData, tsigHMACProvider(tc.secret), "", false, timeSigned); err != nil {
				t.Error(err)
			}
		})
	}
}

const testGoodKeyName = "goodkey."

var (
	errBadKey   = errors.New("this is an intentional error")
	testGoodMAC = []byte{0, 1, 2, 3}
)

// testProvider always generates the same MAC and only accepts the one signature
type testProvider struct {
	GenerateAllKeys bool
}

func (provider *testProvider) Generate(_ []byte, t *TSIG) ([]byte, error) {
	if t.Hdr.Name == testGoodKeyName || provider.GenerateAllKeys {
		return testGoodMAC, nil
	}
	return nil, errBadKey
}

func (*testProvider) Verify(_ []byte, t *TSIG) error {
	if t.Hdr.Name == testGoodKeyName {
		return nil
	}
	return errBadKey
}

func TestTsigGenerateProvider(t *testing.T) {
	tables := []struct {
		keyname string
		mac     []byte
		err     error
	}{
		{
			testGoodKeyName,
			testGoodMAC,
			nil,
		},
		{
			"badkey.",
			nil,
			errBadKey,
		},
	}

	for _, table := range tables {
		t.Run(table.keyname, func(t *testing.T) {
			tsig := TSIG{
				Hdr:        RR_Header{Name: table.keyname, Rrtype: TypeTSIG, Class: ClassANY, Ttl: 0},
				Algorithm:  HmacSHA1,
				TimeSigned: timeSigned,
				Fudge:      300,
				OrigId:     42,
			}
			req := &Msg{
				MsgHdr:   MsgHdr{Opcode: OpcodeUpdate},
				Question: []Question{{Name: "example.com.", Qtype: TypeSOA, Qclass: ClassINET}},
				Extra:    []RR{&tsig},
			}

			_, mac, err := TsigGenerateWithProvider(req, new(testProvider), "", false)
			if err != table.err {
				t.Fatalf("error doesn't match: expected '%s' but got '%s'", table.err, err)
			}
			expectedMAC := hex.EncodeToString(table.mac)
			if mac != expectedMAC {
				t.Fatalf("MAC doesn't match: expected '%s' but got '%s'", table.mac, expectedMAC)
			}
		})
	}
}

func TestTsigVerifyProvider(t *testing.T) {
	tables := []struct {
		keyname string
		err     error
	}{
		{
			testGoodKeyName,
			nil,
		},
		{
			"badkey.",
			errBadKey,
		},
	}

	for _, table := range tables {
		t.Run(table.keyname, func(t *testing.T) {
			tsig := TSIG{
				Hdr:        RR_Header{Name: table.keyname, Rrtype: TypeTSIG, Class: ClassANY, Ttl: 0},
				Algorithm:  HmacSHA1,
				TimeSigned: timeSigned,
				Fudge:      300,
				OrigId:     42,
			}
			req := &Msg{
				MsgHdr:   MsgHdr{Opcode: OpcodeUpdate},
				Question: []Question{{Name: "example.com.", Qtype: TypeSOA, Qclass: ClassINET}},
				Extra:    []RR{&tsig},
			}

			provider := &testProvider{true}
			msgData, _, err := TsigGenerateWithProvider(req, provider, "", false)
			if err != nil {
				t.Error(err)
			}
			if err = tsigVerify(msgData, provider, "", false, timeSigned); err != table.err {
				t.Fatalf("error doesn't match: expected '%s' but got '%s'", table.err, err)
			}
		})
	}
}
