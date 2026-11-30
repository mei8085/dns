package dns

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"time"
)

// HMAC hashing codes. These are transmitted as domain names.
const (
	HmacSHA1   = "hmac-sha1."
	HmacSHA224 = "hmac-sha224."
	HmacSHA256 = "hmac-sha256."
	HmacSHA384 = "hmac-sha384."
	HmacSHA512 = "hmac-sha512."

	HmacMD5 = "hmac-md5.sig-alg.reg.int." // Deprecated: HmacMD5 is no longer supported.
)

// TsigProvider provides the API to plug-in a custom TSIG implementation.
type TsigProvider interface {
	// Generate is passed the DNS message to be signed and the partial TSIG RR. It returns the signature and nil, otherwise an error.
	Generate(msg []byte, t *TSIG) ([]byte, error)
	// Verify is passed the DNS message to be verified and the TSIG RR. If the signature is valid it will return nil, otherwise an error.
	Verify(msg []byte, t *TSIG) error
}

type tsigHMACProvider string

func (key tsigHMACProvider) Generate(msg []byte, t *TSIG) ([]byte, error) {
	// If we barf here, the caller is to blame
	rawsecret, err := fromBase64([]byte(key))
	if err != nil {
		return nil, err
	}
	var h hash.Hash
	switch CanonicalName(t.Algorithm) {
	case HmacSHA1:
		h = hmac.New(sha1.New, rawsecret)
	case HmacSHA224:
		h = hmac.New(sha256.New224, rawsecret)
	case HmacSHA256:
		h = hmac.New(sha256.New, rawsecret)
	case HmacSHA384:
		h = hmac.New(sha512.New384, rawsecret)
	case HmacSHA512:
		h = hmac.New(sha512.New, rawsecret)
	default:
		return nil, ErrKeyAlg
	}
	h.Write(msg)
	return h.Sum(nil), nil
}

func (key tsigHMACProvider) Verify(msg []byte, t *TSIG) error {
	b, err := key.Generate(msg, t)
	if err != nil {
		return err
	}
	mac, err := hex.DecodeString(t.MAC)
	if err != nil {
		return err
	}
	if !hmac.Equal(b, mac) {
		return ErrSig
	}
	return nil
}

type tsigSecretProvider map[string]string

func (ts tsigSecretProvider) Generate(msg []byte, t *TSIG) ([]byte, error) {
	key, ok := ts[t.Hdr.Name]
	if !ok {
		return nil, ErrSecret
	}
	return tsigHMACProvider(key).Generate(msg, t)
}

func (ts tsigSecretProvider) Verify(msg []byte, t *TSIG) error {
	key, ok := ts[t.Hdr.Name]
	if !ok {
		return ErrSecret
	}
	return tsigHMACProvider(key).Verify(msg, t)
}

// TSIG is the RR the holds the transaction signature of a message.
// See RFC 2845 and RFC 4635.
type TSIG struct {
	Hdr        RR_Header
	Algorithm  string `dns:"domain-name"`
	TimeSigned uint64 `dns:"uint48"`
	Fudge      uint16
	MACSize    uint16
	MAC        string `dns:"size-hex:MACSize"`
	OrigId     uint16
	Error      uint16
	OtherLen   uint16
	OtherData  string `dns:"size-hex:OtherLen"`
}

// TSIG has no official presentation format, but this will suffice.

func (rr *TSIG) String() string {
	s := "\n;; TSIG PSEUDOSECTION:\n; " // add another semi-colon to signify TSIG does not have a presentation format
	s += rr.Hdr.String() +
		" " + rr.Algorithm +
		" " + tsigTimeToString(rr.TimeSigned) +
		" " + strconv.Itoa(int(rr.Fudge)) +
		" " + strconv.Itoa(int(rr.MACSize)) +
		" " + strings.ToUpper(rr.MAC) +
		" " + strconv.Itoa(int(rr.OrigId)) +
		" " + strconv.Itoa(int(rr.Error)) + // BIND prints NOERROR
		" " + strconv.Itoa(int(rr.OtherLen)) +
		" " + rr.OtherData
	return s
}

func (*TSIG) parse(c *zlexer, origin string) *ParseError {
	return &ParseError{err: "TSIG records do not have a presentation format"}
}

// The following values must be put in wireformat, so that the MAC can be calculated.
// RFC 2845, section 3.4.2. TSIG Variables.
type tsigWireFmt struct {
	// From RR_Header
	Name  string `dns:"domain-name"`
	Class uint16
	Ttl   uint32
	// Rdata of the TSIG
	Algorithm  string `dns:"domain-name"`
	TimeSigned uint64 `dns:"uint48"`
	Fudge      uint16
	// MACSize, MAC and OrigId excluded
	Error     uint16
	OtherLen  uint16
	OtherData string `dns:"size-hex:OtherLen"`
}

// If we have the MAC use this type to convert it to wiredata. Section 3.4.3. Request MAC
type macWireFmt struct {
	MACSize uint16
	MAC     string `dns:"size-hex:MACSize"`
}

// 3.3. Time values used in TSIG calculations
type timerWireFmt struct {
	TimeSigned uint64 `dns:"uint48"`
	Fudge      uint16
}

// TsigGenerate fills out the TSIG record attached to the message.
// The message should contain a "stub" TSIG RR with the algorithm, key name
// (owner name of the RR), time fudge (defaults to 300 seconds) and the current
// time The TSIG MAC is saved in that Tsig RR. When TsigGenerate is called for
// the first time requestMAC should be set to the empty string and timersOnly to
// false.
func TsigGenerate(m *Msg, secret, requestMAC string, timersOnly bool) ([]byte, string, error) {
	return TsigGenerateWithProvider(m, tsigHMACProvider(secret), requestMAC, timersOnly)
}

// TsigGenerateWithProvider is similar to TsigGenerate, but allows for a custom TsigProvider.
func TsigGenerateWithProvider(m *Msg, provider TsigProvider, requestMAC string, timersOnly bool) ([]byte, string, error) {
	if m.IsTsig() == nil {
		panic("dns: TSIG not last RR in additional")
	}

	rr := m.Extra[len(m.Extra)-1].(*TSIG)
	m.Extra = m.Extra[0 : len(m.Extra)-1] // kill the TSIG from the msg
	mbuf, err := m.Pack()
	if err != nil {
		return nil, "", err
	}

	buf, err := tsigBuffer(mbuf, rr, requestMAC, timersOnly)
	if err != nil {
		return nil, "", err
	}

	t := new(TSIG)
	// Copy all TSIG fields except MAC, its size, and time signed which are filled when signing.
	*t = *rr
	t.TimeSigned = 0
	t.MAC = ""
	t.MACSize = 0

	// Sign unless there is a key or MAC validation error (RFC 8945 5.3.2)
	if rr.Error != RcodeBadKey && rr.Error != RcodeBadSig {
		mac, err := provider.Generate(buf, rr)
		if err != nil {
			return nil, "", err
		}
		t.TimeSigned = rr.TimeSigned
		t.MAC = hex.EncodeToString(mac)
		t.MACSize = uint16(len(t.MAC) / 2) // Size is half!
	}

	tbuf := make([]byte, Len(t))
	off, err := PackRR(t, tbuf, 0, nil, false)
	if err != nil {
		return nil, "", err
	}
	mbuf = append(mbuf, tbuf[:off]...)
	// Update the ArCount directly in the buffer.
	binary.BigEndian.PutUint16(mbuf[10:], uint16(len(m.Extra)+1))

	return mbuf, t.MAC, nil
}

// TsigVerify verifies the TSIG on a message. If the signature does not
// validate the returned error contains the cause. If the signature is OK, the
// error is nil.
func TsigVerify(msg []byte, secret, requestMAC string, timersOnly bool) error {
	return tsigVerify(msg, tsigHMACProvider(secret), requestMAC, timersOnly, uint64(time.Now().Unix()))
}

// TsigVerifyWithProvider is similar to TsigVerify, but allows for a custom TsigProvider.
func TsigVerifyWithProvider(msg []byte, provider TsigProvider, requestMAC string, timersOnly bool) error {
	return tsigVerify(msg, provider, requestMAC, timersOnly, uint64(time.Now().Unix()))
}

// BadTime reports the server time carried by an authenticated TSIG BADTIME
// response. It is returned by TsigBadTime, TsigBadTimeWithProvider and by the
// client read paths when they receive such a response.
//
// The server time is only reported after the MAC of the response has been
// verified against the MAC of the request that is being answered. The TSIG
// variables covered by that MAC include the Other Data field, so the time is
// authenticated and bound to this request; see RFC 8945, Section 5.2.3. The
// reported time is diagnostic information only: it is never used to change the
// local clock.
type BadTime struct {
	// ServerTime is the server's clock, taken from the 48-bit Other Data
	// field of the BADTIME response. Its authenticity rests on the verified
	// MAC that also covers RequestMAC.
	ServerTime time.Time
	// ClientTime is the clock value the server echoed in the Time Signed
	// field, i.e. the time it claims to have received from the client.
	ClientTime time.Time
	// Fudge is the window the server echoed from the request.
	Fudge uint16
	// Algorithm is the TSIG algorithm used to authenticate the response.
	Algorithm string
	// KeyName is the name of the TSIG key that authenticated the response.
	KeyName string
	// RequestMAC is the MAC of the request this response is bound to. It is
	// the evidence that the reported time belongs to this request.
	RequestMAC string
	// ResponseMAC is the MAC of the BADTIME response itself.
	ResponseMAC string
}

// Error implements the error interface.
func (e *BadTime) Error() string {
	return fmt.Sprintf("dns: TSIG BADTIME: server time %s, client time %s, fudge %d, key %s",
		e.ServerTime.UTC().Format(time.RFC3339), e.ClientTime.UTC().Format(time.RFC3339), e.Fudge, e.KeyName)
}

// Unwrap returns ErrBadTime and ErrAuth, so errors.Is(err, ErrBadTime)
// identifies an authenticated clock skew report while errors.Is(err, ErrAuth)
// keeps classifying it as an authentication failure. Other authentication
// failures, such as a bad MAC or an unknown key, still return their own error
// unchanged and never match ErrBadTime.
func (e *BadTime) Unwrap() []error { return []error{ErrBadTime, ErrAuth} }

// TsigBadTime inspects a TSIG BADTIME response and returns the server time it
// reports, authenticated against the MAC of the request it answers.
//
// requestMAC must be the MAC of the request (the value returned when the
// request was signed, e.g. by TsigGenerate). It is part of the MAC input of a
// signed error response (RFC 8945, Section 5.3.2) and is what binds the
// reported server time to this request. Without it no trusted time can be
// obtained and ErrBadTimeRequestMAC is returned.
//
// The response must be a NOTAUTH response carrying TSIG error BADTIME and a
// non-empty MAC; anything else fails with ErrNotBadTime or ErrBadTimeUnsigned.
// A MAC or key failure is returned unchanged, so clock skew stays distinct
// from other authentication failures. The server time must be present as a
// 48-bit value in the Other Data field (Other Len 6), otherwise
// ErrBadTimeOtherLen is returned.
//
// The time window of the response itself is not checked: a BADTIME response
// echoes the client's Time Signed precisely so that its own validity cannot be
// judged by the skewed clock it reports (RFC 8945, Section 5.2.3). The MAC —
// computed over the full TSIG variables, including the echoed time and the
// server time, with requestMAC as the prior MAC — is what authenticates the
// report and binds it to this request, so an old or foreign report cannot be
// replayed. Ordinary responses and the existing TsigVerify functions are not
// affected by this function and keep their own time validity rules. The
// returned time is diagnostic information only; it is never used to adjust the
// local clock.
func TsigBadTime(msg []byte, secret, requestMAC string) (*BadTime, error) {
	return tsigBadTime(msg, tsigHMACProvider(secret), requestMAC)
}

// TsigBadTimeWithProvider is similar to TsigBadTime, but allows for a custom TsigProvider.
func TsigBadTimeWithProvider(msg []byte, provider TsigProvider, requestMAC string) (*BadTime, error) {
	return tsigBadTime(msg, provider, requestMAC)
}

func tsigBadTime(msg []byte, provider TsigProvider, requestMAC string) (*BadTime, error) {
	stripped, tsig, rcode, err := stripTsigData(msg)
	if err != nil {
		return nil, err
	}
	if rcode != RcodeNotAuth || tsig.Error != RcodeBadTime {
		return nil, ErrNotBadTime
	}

	return badTimeFromTsig(stripped, tsig, provider, requestMAC)
}

// badTimeFromTsig authenticates the BADTIME response that has been split off
// from the message and returns the server time it reports.
func badTimeFromTsig(stripped []byte, tsig *TSIG, provider TsigProvider, requestMAC string) (*BadTime, error) {
	// RFC 8945, Section 5.2.3: a BADTIME response MUST be signed. An unsigned
	// one carries a server time that nobody vouches for.
	if tsig.MAC == "" || tsig.MACSize == 0 {
		return nil, ErrBadTimeUnsigned
	}
	// Without the request MAC the response cannot be tied to a request: any
	// previously signed BADTIME response could be replayed.
	if requestMAC == "" {
		return nil, ErrBadTimeRequestMAC
	}

	// Verify the MAC over the full TSIG variables, which include the echoed
	// Time Signed and the server time in Other Data. A successful check
	// authenticates the server time read below and, through requestMAC, ties
	// it to this request. There is deliberately no time-window check here: see
	// the documentation of TsigBadTime.
	if err := verifyTsigMAC(stripped, tsig, provider, requestMAC, false); err != nil {
		return nil, err
	}

	serverTime, err := tsigOtherDataTime(tsig)
	if err != nil {
		return nil, err
	}

	return &BadTime{
		ServerTime:  time.Unix(int64(serverTime), 0).UTC(),
		ClientTime:  time.Unix(int64(tsig.TimeSigned), 0).UTC(),
		Fudge:       tsig.Fudge,
		Algorithm:   tsig.Algorithm,
		KeyName:     CanonicalName(tsig.Hdr.Name),
		RequestMAC:  requestMAC,
		ResponseMAC: tsig.MAC,
	}, nil
}

// tsigOtherDataTime interprets the Other Data field of a BADTIME response as
// the server's current time (RFC 8945, Section 5.2.3: a 48-bit integer in a
// 6 octet Other Len field).
func tsigOtherDataTime(tsig *TSIG) (uint64, error) {
	if tsig.OtherLen != 6 {
		return 0, ErrBadTimeOtherLen
	}
	b, err := hex.DecodeString(tsig.OtherData)
	if err != nil || len(b) != 6 {
		return 0, ErrBadTimeOtherLen
	}
	return uint64(b[0])<<40 | uint64(b[1])<<32 | uint64(b[2])<<24 | uint64(b[3])<<16 | uint64(b[4])<<8 | uint64(b[5]), nil
}

// actual implementation of TsigVerify, taking the current time ('now') as a parameter for the convenience of tests.
func tsigVerify(msg []byte, provider TsigProvider, requestMAC string, timersOnly bool, now uint64) error {
	// Strip the TSIG from the incoming msg. stripTsig rejects a NOTAUTH
	// response with ErrAuth, as it always has.
	stripped, tsig, err := stripTsig(msg)
	if err != nil {
		return err
	}
	return verifyTsigParsed(stripped, tsig, provider, requestMAC, timersOnly, now)
}

// verifyTsigParsed verifies the MAC and the time window of a TSIG RR that has
// already been split off from its message. It applies the same checks, in the
// same order, as TsigVerify.
func verifyTsigParsed(stripped []byte, tsig *TSIG, provider TsigProvider, requestMAC string, timersOnly bool, now uint64) error {
	if err := verifyTsigMAC(stripped, tsig, provider, requestMAC, timersOnly); err != nil {
		return err
	}

	// Fudge factor works both ways. A message can arrive before it was signed because
	// of clock skew.
	// We check this after verifying the signature, following draft-ietf-dnsop-rfc2845bis
	// instead of RFC2845, in order to prevent a security vulnerability as reported in CVE-2017-3142/3143.
	ti := now - tsig.TimeSigned
	if now < tsig.TimeSigned {
		ti = tsig.TimeSigned - now
	}
	if uint64(tsig.Fudge) < ti {
		return ErrTime
	}

	return nil
}

// verifyTsigMAC verifies the MAC of a TSIG RR that has already been split off
// from its message.
func verifyTsigMAC(stripped []byte, tsig *TSIG, provider TsigProvider, requestMAC string, timersOnly bool) error {
	buf, err := tsigBuffer(stripped, tsig, requestMAC, timersOnly)
	if err != nil {
		return err
	}
	return provider.Verify(buf, tsig)
}

// tsigVerifyResponse verifies the TSIG on a response to the request with MAC
// requestMAC. Ordinary responses keep the exact rules of TsigVerify: a NOTAUTH
// response is rejected with ErrAuth and a response outside the time window
// with ErrTime.
//
// The one exception is a NOTAUTH response carrying TSIG error BADTIME. Such a
// response is signed by the server precisely so the client can authenticate
// the server time it reports (RFC 8945, Section 5.2.3). When it authenticates,
// the returned error is a *BadTime that carries that time; when it does not,
// the signature, key or time error is returned unchanged, keeping clock skew
// distinct from every other authentication failure.
func tsigVerifyResponse(msg []byte, provider TsigProvider, requestMAC string, timersOnly bool, now uint64) error {
	stripped, tsig, rcode, err := stripTsigData(msg)
	if err != nil {
		// Keep the historical precedence: a NOTAUTH message is reported as
		// ErrAuth even when the rest of it cannot be parsed.
		if dh, _, herr := unpackMsgHdr(msg, 0); herr == nil && dh.Arcount != 0 && int(dh.Bits&0xF) == RcodeNotAuth {
			return ErrAuth
		}
		return err
	}
	if rcode != RcodeNotAuth {
		return verifyTsigParsed(stripped, tsig, provider, requestMAC, timersOnly, now)
	}
	if tsig.Error != RcodeBadTime {
		return ErrAuth
	}
	// A BADTIME response is signed with the full TSIG variables, never with
	// timers only, so the Other Data (and thus the server time) is covered by
	// the MAC.
	bt, err := badTimeFromTsig(stripped, tsig, provider, requestMAC)
	if err != nil {
		return err
	}
	return bt
}

// Create a wiredata buffer for the MAC calculation.
func tsigBuffer(msgbuf []byte, rr *TSIG, requestMAC string, timersOnly bool) ([]byte, error) {
	var buf []byte
	if rr.TimeSigned == 0 {
		rr.TimeSigned = uint64(time.Now().Unix())
	}
	if rr.Fudge == 0 {
		rr.Fudge = 300 // Standard (RFC) default.
	}

	// Replace message ID in header with original ID from TSIG
	binary.BigEndian.PutUint16(msgbuf[0:2], rr.OrigId)

	if requestMAC != "" {
		m := new(macWireFmt)
		m.MACSize = uint16(len(requestMAC) / 2)
		m.MAC = requestMAC
		buf = make([]byte, len(requestMAC)) // long enough
		n, err := packMacWire(m, buf)
		if err != nil {
			return nil, err
		}
		buf = buf[:n]
	}

	tsigvar := make([]byte, DefaultMsgSize)
	if timersOnly {
		tsig := new(timerWireFmt)
		tsig.TimeSigned = rr.TimeSigned
		tsig.Fudge = rr.Fudge
		n, err := packTimerWire(tsig, tsigvar)
		if err != nil {
			return nil, err
		}
		tsigvar = tsigvar[:n]
	} else {
		tsig := new(tsigWireFmt)
		tsig.Name = CanonicalName(rr.Hdr.Name)
		tsig.Class = ClassANY
		tsig.Ttl = rr.Hdr.Ttl
		tsig.Algorithm = CanonicalName(rr.Algorithm)
		tsig.TimeSigned = rr.TimeSigned
		tsig.Fudge = rr.Fudge
		tsig.Error = rr.Error
		tsig.OtherLen = rr.OtherLen
		tsig.OtherData = rr.OtherData
		n, err := packTsigWire(tsig, tsigvar)
		if err != nil {
			return nil, err
		}
		tsigvar = tsigvar[:n]
	}

	if requestMAC != "" {
		x := append(buf, msgbuf...)
		buf = append(x, tsigvar...)
	} else {
		buf = append(msgbuf, tsigvar...)
	}
	return buf, nil
}

// Strip the TSIG from the raw message. A NOTAUTH message is rejected with
// ErrAuth, as before: it is an error response and not a verified answer. Use
// stripTsigData to inspect such a response, e.g. to authenticate a BADTIME
// server time.
func stripTsig(msg []byte) ([]byte, *TSIG, error) {
	// Check the header first so the error precedence (ErrNoSig before
	// ErrAuth, both before any parsing error) stays as it has always been.
	dh, _, err := unpackMsgHdr(msg, 0)
	if err != nil {
		return nil, nil, err
	}
	if dh.Arcount == 0 {
		return nil, nil, ErrNoSig
	}
	// Rcode, see msg.go Unpack()
	if int(dh.Bits&0xF) == RcodeNotAuth {
		return nil, nil, ErrAuth
	}

	stripped, tsig, _, err := stripTsigData(msg)
	return stripped, tsig, err
}

// stripTsigData is stripTsig that also reports the message header rcode.
func stripTsigData(msg []byte) ([]byte, *TSIG, int, error) {
	// Copied from msg.go's Unpack() Header, but modified.
	var (
		dh  Header
		err error
	)
	off, tsigoff := 0, 0

	if dh, off, err = unpackMsgHdr(msg, off); err != nil {
		return nil, nil, 0, err
	}
	rcode := int(dh.Bits & 0xF)
	if dh.Arcount == 0 {
		return nil, nil, rcode, ErrNoSig
	}

	for i := 0; i < int(dh.Qdcount); i++ {
		_, off, err = unpackQuestion(msg, off)
		if err != nil {
			return nil, nil, rcode, err
		}
	}

	_, off, err = unpackRRslice(int(dh.Ancount), msg, off)
	if err != nil {
		return nil, nil, rcode, err
	}
	_, off, err = unpackRRslice(int(dh.Nscount), msg, off)
	if err != nil {
		return nil, nil, rcode, err
	}

	rr := new(TSIG)
	var extra RR
	for i := 0; i < int(dh.Arcount); i++ {
		tsigoff = off
		extra, off, err = UnpackRR(msg, off)
		if err != nil {
			return nil, nil, rcode, err
		}
		if extra.Header().Rrtype == TypeTSIG {
			rr = extra.(*TSIG)
			// Adjust Arcount.
			arcount := binary.BigEndian.Uint16(msg[10:])
			binary.BigEndian.PutUint16(msg[10:], arcount-1)
			break
		}
	}
	if rr == nil {
		return nil, nil, rcode, ErrNoSig
	}
	return msg[:tsigoff], rr, rcode, nil
}

// Translate the TSIG time signed into a date. There is no
// need for RFC1982 calculations as this date is 48 bits.
func tsigTimeToString(t uint64) string {
	ti := time.Unix(int64(t), 0).UTC()
	return ti.Format("20060102150405")
}

func packTsigWire(tw *tsigWireFmt, msg []byte) (int, error) {
	// copied from zmsg.go TSIG packing
	// RR_Header
	off, err := PackDomainName(tw.Name, msg, 0, nil, false)
	if err != nil {
		return off, err
	}
	off, err = packUint16(tw.Class, msg, off)
	if err != nil {
		return off, err
	}
	off, err = packUint32(tw.Ttl, msg, off)
	if err != nil {
		return off, err
	}

	off, err = PackDomainName(tw.Algorithm, msg, off, nil, false)
	if err != nil {
		return off, err
	}
	off, err = packUint48(tw.TimeSigned, msg, off)
	if err != nil {
		return off, err
	}
	off, err = packUint16(tw.Fudge, msg, off)
	if err != nil {
		return off, err
	}

	off, err = packUint16(tw.Error, msg, off)
	if err != nil {
		return off, err
	}
	off, err = packUint16(tw.OtherLen, msg, off)
	if err != nil {
		return off, err
	}
	off, err = packStringHex(tw.OtherData, msg, off)
	if err != nil {
		return off, err
	}
	return off, nil
}

func packMacWire(mw *macWireFmt, msg []byte) (int, error) {
	off, err := packUint16(mw.MACSize, msg, 0)
	if err != nil {
		return off, err
	}
	off, err = packStringHex(mw.MAC, msg, off)
	if err != nil {
		return off, err
	}
	return off, nil
}

func packTimerWire(tw *timerWireFmt, msg []byte) (int, error) {
	off, err := packUint48(tw.TimeSigned, msg, 0)
	if err != nil {
		return off, err
	}
	off, err = packUint16(tw.Fudge, msg, off)
	if err != nil {
		return off, err
	}
	return off, nil
}
