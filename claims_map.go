package securetoken

import "encoding/json"

// Map is a schema-less claims payload backed by a plain map. It marshals and
// unmarshals as ordinary JSON and implements RegisteredClaimsProvider by
// extracting the registered fields (iss, sub, exp, ...) on demand, so it
// works with the built-in validation and revocation machinery without
// requiring a dedicated struct.
type Map map[string]any

func (m Map) Marshal() ([]byte, error) { return json.Marshal(m) }

func (m *Map) Unmarshal(b []byte) error { return json.Unmarshal(b, m) }

// RegisteredClaims extracts the registered claim fields present in the map
// into a Claims value. Unrecognized keys are left in the map and are
// unaffected by this call.
func (m Map) RegisteredClaims() *Claims {
	c := &Claims{}
	c.Issuer, _ = m["iss"].(string)
	c.Subject, _ = m["sub"].(string)
	c.Audience = mapStringSlice(m["aud"])
	c.ExpiresAt = mapInt64(m["exp"])
	c.NotBefore = mapInt64(m["nbf"])
	c.IssuedAt = mapInt64(m["iat"])
	c.ID, _ = m["jti"].(string)
	c.KeyID, _ = m["kid"].(string)
	c.Type, _ = m["typ"].(string)
	c.Scope = mapStringSlice(m["scope"])
	c.Roles = mapStringSlice(m["roles"])
	c.TenantID, _ = m["tenant_id"].(string)
	c.SessionID, _ = m["sid"].(string)
	c.FamilyID, _ = m["fid"].(string)
	c.Critical = mapStringSlice(m["crit"])
	return c
}

func mapInt64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	default:
		return 0
	}
}

func mapStringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}
