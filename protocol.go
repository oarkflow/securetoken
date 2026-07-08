package securetoken

import "strings"

type Purpose uint8

const (
	PurposePublic Purpose = iota + 1
	PurposeLocal
	PurposeAuth
	PurposeSeal
)

func (p Purpose) String() string {
	switch p {
	case PurposePublic:
		return "public"
	case PurposeLocal:
		return "local"
	case PurposeAuth:
		return "auth"
	case PurposeSeal:
		return "seal"
	default:
		return "unknown"
	}
}

const (
	Version             = "s1"
	PublicHeader        = "s1.public."
	LocalHeader         = "s1.local."
	AuthHeader          = "s1.auth."
	SealHeader          = "s1.seal."
	DefaultMaxTokenSize = 8192
)

func headerFor(p Purpose) string {
	switch p {
	case PurposePublic:
		return PublicHeader
	case PurposeLocal:
		return LocalHeader
	case PurposeAuth:
		return AuthHeader
	case PurposeSeal:
		return SealHeader
	default:
		return ""
	}
}

func ParsePurpose(token string) Purpose {
	switch {
	case strings.HasPrefix(token, PublicHeader):
		return PurposePublic
	case strings.HasPrefix(token, LocalHeader):
		return PurposeLocal
	case strings.HasPrefix(token, AuthHeader):
		return PurposeAuth
	case strings.HasPrefix(token, SealHeader):
		return PurposeSeal
	default:
		return 0
	}
}
