package securetoken

import (
	"context"
	"encoding/json"
)

// ExtendableClaims is a convenient custom-claims model. Registered claims are
// flattened at the top level, and all non-registered claims are preserved in
// Extra. It is flexible and allocation-using by design; use JSONAppender for
// zero-allocation custom claim encoding in hot paths.
type ExtendableClaims struct {
	Claims
	Extra map[string]json.RawMessage `json:"-"`
}

func (e *ExtendableClaims) RegisteredClaims() *Claims { return &e.Claims }

func (e ExtendableClaims) MarshalJSON() ([]byte, error) {
	base := make(map[string]json.RawMessage, len(e.Extra)+16)
	b, err := json.Marshal(e.Claims)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &base); err != nil {
		return nil, err
	}
	for k, v := range e.Extra {
		if claimKeyIndex(k) >= 0 {
			continue
		}
		base[k] = v
	}
	return json.Marshal(base)
}

func (e *ExtendableClaims) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if err := json.Unmarshal(b, &e.Claims); err != nil {
		return err
	}
	if len(raw) == 0 {
		e.Extra = nil
		return nil
	}
	extra := make(map[string]json.RawMessage, len(raw))
	for k, v := range raw {
		if claimKeyIndex(k) >= 0 {
			continue
		}
		extra[k] = v
	}
	if len(extra) == 0 {
		e.Extra = nil
	} else {
		e.Extra = extra
	}
	return nil
}

func validateClaimsOutput(ctx context.Context, out any, policy ValidationPolicy) error {
	switch v := out.(type) {
	case *Claims:
		if err := ValidateClaims(ctx, *v, policy); err != nil {
			return err
		}
	case RegisteredClaimsProvider:
		c := v.RegisteredClaims()
		if c != nil {
			if err := ValidateClaims(ctx, *c, policy); err != nil {
				return err
			}
		}
	}
	if v, ok := out.(CustomClaimsValidator); ok {
		return v.ValidateCustomClaims(ctx, policy)
	}
	return nil
}
