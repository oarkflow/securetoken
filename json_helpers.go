package securetoken

import (
	"context"
	"encoding/json"
)

func unmarshalAndValidate(ctx context.Context, payload []byte, out any, policy ValidationPolicy) error {
	if err := json.Unmarshal(payload, out); err != nil {
		return err
	}
	return validateClaimsOutput(ctx, out, policy)
}
