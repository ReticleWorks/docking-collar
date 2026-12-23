package specengine

import "errors"

// Denial reason codes. They name why a call was refused without naming a
// credential, reference, origin or caller-supplied value, so they are safe in
// a receipt, a telemetry code and a client message.
const (
	ReasonGrantDenied           = "grant_denied"
	ReasonCredentialUnavailable = "credential_unavailable"
	ReasonOAuthExchangeFailed   = "oauth_exchange_failed"
	ReasonScopeLookupFailed     = "scope_lookup_failed"
	ReasonAuthorityDenied       = "authority_denied"
	ReasonProfileHidden         = "profile_hidden"
	reasonNotConfigured         = "not_configured:"
)

// DenialError is ErrDenied with a structured reason. errors.Is(err,
// ErrDenied) still holds, so every existing refusal path is unchanged.
type DenialError struct{ Reason string }

func (e *DenialError) Error() string        { return ErrDenied.Error() + " (" + e.Reason + ")" }
func (e *DenialError) Is(target error) bool { return target == ErrDenied }

// UnknownError retains a safe failure class for telemetry while preserving the
// established unknown-outcome contract for writes.
type UnknownError struct{ Reason string }

func (e *UnknownError) Error() string        { return ErrUnknown.Error() }
func (e *UnknownError) Is(target error) bool { return target == ErrUnknown }

type UpstreamError struct{ Reason string }

func (e *UpstreamError) Error() string        { return ErrUpstream.Error() }
func (e *UpstreamError) Is(target error) bool { return target == ErrUpstream }

// Denied returns ErrDenied carrying reason.
func Denied(reason string) error {
	if reason == "" {
		return ErrDenied
	}
	return &DenialError{Reason: reason}
}

// Refused keeps the reason of an inner denial and turns any other failure
// into a plain ErrDenied, as the callers did before.
func Refused(err error) error {
	var denial *DenialError
	if errors.As(err, &denial) {
		return denial
	}
	return ErrDenied
}

// DenialReason is the structured reason of err, or "".
func DenialReason(err error) string {
	var denial *DenialError
	if errors.As(err, &denial) {
		return denial.Reason
	}
	var unknown *UnknownError
	if errors.As(err, &unknown) {
		return unknown.Reason
	}
	var upstream *UpstreamError
	if errors.As(err, &upstream) {
		return upstream.Reason
	}
	return ""
}
