package securetoken

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
)

const hexDigits = "0123456789abcdef"

func marshalPayloadAppend(dst []byte, payload any) ([]byte, error) {
	switch v := payload.(type) {
	case JSONAppender:
		return v.AppendJSON(dst), nil
	case Claims:
		return AppendClaimsJSON(dst, &v), nil
	case *Claims:
		if v == nil {
			return append(dst, "null"...), nil
		}
		return AppendClaimsJSON(dst, v), nil
	case CompactClaims:
		return AppendCompactClaimsJSON(dst, &v), nil
	case *CompactClaims:
		if v == nil {
			return append(dst, "null"...), nil
		}
		return AppendCompactClaimsJSON(dst, v), nil
	case []byte:
		return append(dst, v...), nil
	case json.RawMessage:
		return append(dst, v...), nil
	default:
		b, err := json.Marshal(payload)
		if err != nil {
			return dst, err
		}
		return append(dst, b...), nil
	}
}

func AppendClaimsJSON(dst []byte, c *Claims) []byte {
	dst = append(dst, '{')
	comma := false
	dst = appendClaimString(dst, &comma, "iss", c.Issuer)
	dst = appendClaimString(dst, &comma, "sub", c.Subject)
	dst = appendClaimStrings(dst, &comma, "aud", c.Audience)
	dst = appendClaimInt(dst, &comma, "exp", c.ExpiresAt)
	dst = appendClaimInt(dst, &comma, "nbf", c.NotBefore)
	dst = appendClaimInt(dst, &comma, "iat", c.IssuedAt)
	dst = appendClaimString(dst, &comma, "jti", c.ID)
	dst = appendClaimString(dst, &comma, "kid", c.KeyID)
	dst = appendClaimString(dst, &comma, "typ", c.Type)
	dst = appendClaimStrings(dst, &comma, "scope", c.Scope)
	dst = appendClaimStrings(dst, &comma, "roles", c.Roles)
	dst = appendClaimString(dst, &comma, "tenant_id", c.TenantID)
	dst = appendClaimString(dst, &comma, "sid", c.SessionID)
	dst = appendClaimString(dst, &comma, "fid", c.FamilyID)
	dst = appendClaimStrings(dst, &comma, "crit", c.Critical)
	dst = append(dst, '}')
	return dst
}

func AppendCompactClaimsJSON(dst []byte, c *CompactClaims) []byte {
	dst = append(dst, '{')
	comma := false
	dst = appendClaimString(dst, &comma, "sub", c.Sub)
	dst = appendClaimInt(dst, &comma, "exp", c.Exp)
	dst = appendClaimInt(dst, &comma, "iat", c.Iat)
	dst = appendClaimString(dst, &comma, "aud", c.Aud)
	dst = appendClaimString(dst, &comma, "iss", c.Iss)
	dst = appendClaimString(dst, &comma, "jti", c.JTI)
	dst = appendClaimString(dst, &comma, "typ", c.Typ)
	dst = append(dst, '}')
	return dst
}

func appendClaimString(dst []byte, comma *bool, name, value string) []byte {
	if value == "" {
		return dst
	}
	if *comma {
		dst = append(dst, ',')
	} else {
		*comma = true
	}
	dst = appendJSONString(dst, name)
	dst = append(dst, ':')
	return appendJSONString(dst, value)
}

func appendClaimInt(dst []byte, comma *bool, name string, value int64) []byte {
	if value == 0 {
		return dst
	}
	if *comma {
		dst = append(dst, ',')
	} else {
		*comma = true
	}
	dst = appendJSONString(dst, name)
	dst = append(dst, ':')
	return strconv.AppendInt(dst, value, 10)
}

func appendClaimStrings(dst []byte, comma *bool, name string, values []string) []byte {
	if len(values) == 0 {
		return dst
	}
	if *comma {
		dst = append(dst, ',')
	} else {
		*comma = true
	}
	dst = appendJSONString(dst, name)
	dst = append(dst, ':', '[')
	for i, value := range values {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = appendJSONString(dst, value)
	}
	dst = append(dst, ']')
	return dst
}

func appendJSONString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '\\' && c != '"' {
			continue
		}
		dst = append(dst, s[start:i]...)
		switch c {
		case '\\', '"':
			dst = append(dst, '\\', c)
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\r':
			dst = append(dst, '\\', 'r')
		case '\t':
			dst = append(dst, '\\', 't')
		default:
			dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0x0f])
		}
		start = i + 1
	}
	dst = append(dst, s[start:]...)
	dst = append(dst, '"')
	return dst
}

func unmarshalClaimsFast(b []byte, c *Claims) error {
	return unmarshalClaimsFastPolicy(b, c, false)
}

func unmarshalClaimsFastPolicy(b []byte, c *Claims, rejectUnknown bool) error {
	if hasJSONEscapes(b) {
		if err := validateClaimsTopLevel(b, rejectUnknown); err != nil {
			return err
		}
		return json.Unmarshal(b, c)
	}
	p := claimParser{b: b, arr: c.arrayScratch[:0], rejectUnknown: rejectUnknown}
	return p.parseClaims(c)
}

func unmarshalCompactClaimsFast(b []byte, c *CompactClaims) error {
	if hasJSONEscapes(b) {
		if err := validateClaimsTopLevel(b, false); err != nil {
			return err
		}
		return json.Unmarshal(b, c)
	}
	var obj Claims
	if err := unmarshalClaimsFast(b, &obj); err != nil {
		return err
	}
	c.Sub = obj.Subject
	c.Exp = obj.ExpiresAt
	c.Iat = obj.IssuedAt
	if len(obj.Audience) > 0 {
		c.Aud = obj.Audience[0]
	}
	c.Iss = obj.Issuer
	c.JTI = obj.ID
	c.Typ = obj.Type
	return nil
}

func unmarshalPayload(payload []byte, out any) error {
	return unmarshalPayloadPolicy(payload, out, ValidationPolicy{})
}

func unmarshalPayloadPolicy(payload []byte, out any, policy ValidationPolicy) error {
	switch v := out.(type) {
	case *Claims:
		return unmarshalClaimsFastPolicy(payload, v, policy.RejectUnknownClaims)
	case *CompactClaims:
		return unmarshalCompactClaimsFast(payload, v)
	default:
		if policy.RejectUnknownClaims {
			return decodeClaimsStrict(payload, out)
		}
		return json.Unmarshal(payload, out)
	}
}

func validateClaimsTopLevel(b []byte, rejectUnknown bool) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return ErrMalformedClaims
	}
	var seen uint64
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return ErrMalformedClaims
		}
		key, ok := tok.(string)
		if !ok {
			return ErrMalformedClaims
		}
		idx := claimKeyIndex(key)
		if idx >= 0 {
			bit := uint64(1) << uint(idx)
			if seen&bit != 0 {
				return ErrDuplicateClaim
			}
			seen |= bit
		} else if rejectUnknown {
			return ErrUnknownClaim
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return ErrMalformedClaims
		}
	}
	if tok, err = dec.Token(); err != nil || tok != json.Delim('}') {
		return ErrMalformedClaims
	}
	return nil
}

func hasJSONEscapes(b []byte) bool {
	for _, c := range b {
		if c == '\\' {
			return true
		}
	}
	return false
}

func claimKeyIndex(key string) int {
	switch key {
	case "iss":
		return 0
	case "sub":
		return 1
	case "aud":
		return 2
	case "exp":
		return 3
	case "nbf":
		return 4
	case "iat":
		return 5
	case "jti":
		return 6
	case "kid":
		return 7
	case "typ":
		return 8
	case "scope":
		return 9
	case "roles":
		return 10
	case "tenant_id":
		return 11
	case "sid":
		return 12
	case "fid":
		return 13
	case "crit":
		return 14
	default:
		return -1
	}
}

func countArrayStringItems(b []byte) int {
	inString := false
	inArray := false
	count := 0
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '"':
			if inString && inArray {
				count++
			}
			inString = !inString
		case '[':
			if !inString {
				inArray = true
			}
		case ']':
			if !inString {
				inArray = false
			}
		}
	}
	return count
}

type claimParser struct {
	b             []byte
	i             int
	arr           []string
	seen          uint64
	rejectUnknown bool
}

func (p *claimParser) parseClaims(c *Claims) error {
	*c = Claims{}
	p.skipWS()
	if !p.consume('{') {
		return errors.New("securetoken: malformed claims object")
	}
	p.skipWS()
	if p.consume('}') {
		return nil
	}
	for {
		p.skipWS()
		key, ok := p.parseString()
		if !ok {
			return errors.New("securetoken: malformed claims key")
		}
		p.skipWS()
		if !p.consume(':') {
			return errors.New("securetoken: malformed claims separator")
		}
		p.skipWS()
		idx := claimKeyIndex(key)
		if idx >= 0 {
			bit := uint64(1) << uint(idx)
			if p.seen&bit != 0 {
				return ErrDuplicateClaim
			}
			p.seen |= bit
		} else if p.rejectUnknown {
			return ErrUnknownClaim
		}
		switch key {
		case "iss":
			c.Issuer, ok = p.parseString()
		case "sub":
			c.Subject, ok = p.parseString()
		case "aud":
			if p.peek() == '[' {
				c.Audience, ok = p.parseStringArray()
			} else {
				var s string
				s, ok = p.parseString()
				if ok {
					start := len(p.arr)
					p.arr = append(p.arr, s)
					c.Audience = p.arr[start:len(p.arr):len(p.arr)]
				}
			}
		case "exp":
			c.ExpiresAt, ok = p.parseInt()
		case "nbf":
			c.NotBefore, ok = p.parseInt()
		case "iat":
			c.IssuedAt, ok = p.parseInt()
		case "jti":
			c.ID, ok = p.parseString()
		case "kid":
			c.KeyID, ok = p.parseString()
		case "typ":
			c.Type, ok = p.parseString()
		case "scope":
			c.Scope, ok = p.parseStringArray()
		case "roles":
			c.Roles, ok = p.parseStringArray()
		case "tenant_id":
			c.TenantID, ok = p.parseString()
		case "sid":
			c.SessionID, ok = p.parseString()
		case "fid":
			c.FamilyID, ok = p.parseString()
		case "crit":
			c.Critical, ok = p.parseStringArray()
		default:
			ok = p.skipValue()
		}
		if !ok {
			return errors.New("securetoken: malformed claims value")
		}
		p.skipWS()
		if p.consume('}') {
			return nil
		}
		if !p.consume(',') {
			return errors.New("securetoken: malformed claims delimiter")
		}
	}
}

func (p *claimParser) parseString() (string, bool) {
	if !p.consume('"') {
		return "", false
	}
	start := p.i
	for p.i < len(p.b) {
		if p.b[p.i] == '"' {
			s := bytesToString(p.b[start:p.i])
			p.i++
			return s, true
		}
		if p.b[p.i] < 0x20 {
			return "", false
		}
		p.i++
	}
	return "", false
}

func (p *claimParser) parseStringArray() ([]string, bool) {
	if !p.consume('[') {
		return nil, false
	}
	p.skipWS()
	start := len(p.arr)
	if p.consume(']') {
		return p.arr[start:len(p.arr):len(p.arr)], true
	}
	for {
		p.skipWS()
		s, ok := p.parseString()
		if !ok {
			return nil, false
		}
		p.arr = append(p.arr, s)
		p.skipWS()
		if p.consume(']') {
			return p.arr[start:len(p.arr):len(p.arr)], true
		}
		if !p.consume(',') {
			return nil, false
		}
	}
}

func (p *claimParser) parseInt() (int64, bool) {
	neg := false
	if p.i < len(p.b) && p.b[p.i] == '-' {
		neg = true
		p.i++
	}
	if p.i >= len(p.b) || p.b[p.i] < '0' || p.b[p.i] > '9' {
		return 0, false
	}
	var n int64
	for p.i < len(p.b) {
		c := p.b[p.i]
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int64(c-'0')
		p.i++
	}
	if neg {
		n = -n
	}
	return n, true
}

func (p *claimParser) skipValue() bool {
	p.skipWS()
	switch p.peek() {
	case '"':
		_, ok := p.parseString()
		return ok
	case '{':
		return p.skipComposite('{', '}')
	case '[':
		return p.skipComposite('[', ']')
	case 't':
		return p.consumeLiteral("true")
	case 'f':
		return p.consumeLiteral("false")
	case 'n':
		return p.consumeLiteral("null")
	default:
		_, ok := p.parseNumberValue()
		return ok
	}
}

func (p *claimParser) parseNumberValue() (float64, bool) {
	start := p.i
	if p.i < len(p.b) && p.b[p.i] == '-' {
		p.i++
	}
	for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
		p.i++
	}
	if p.i < len(p.b) && p.b[p.i] == '.' {
		p.i++
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
		}
	}
	if p.i < len(p.b) && (p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		p.i++
		if p.i < len(p.b) && (p.b[p.i] == '+' || p.b[p.i] == '-') {
			p.i++
		}
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
		}
	}
	if p.i == start {
		return 0, false
	}
	n, err := strconv.ParseFloat(bytesToString(p.b[start:p.i]), 64)
	return n, err == nil
}

func (p *claimParser) skipComposite(open, close byte) bool {
	if !p.consume(open) {
		return false
	}
	depth := 1
	inString := false
	for p.i < len(p.b) {
		c := p.b[p.i]
		p.i++
		if inString {
			if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return true
			}
		}
	}
	return false
}

func (p *claimParser) consumeLiteral(s string) bool {
	if len(p.b)-p.i < len(s) || string(p.b[p.i:p.i+len(s)]) != s {
		return false
	}
	p.i += len(s)
	return true
}

func (p *claimParser) skipWS() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\n', '\r', '\t':
			p.i++
		default:
			return
		}
	}
}

func (p *claimParser) consume(c byte) bool {
	if p.i < len(p.b) && p.b[p.i] == c {
		p.i++
		return true
	}
	return false
}

func (p *claimParser) peek() byte {
	if p.i >= len(p.b) {
		return 0
	}
	return p.b[p.i]
}
