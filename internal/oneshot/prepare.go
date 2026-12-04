package oneshot

import (
	"fmt"
	"slices"
)

// PrepareShareOptions describes the plaintext metadata and encryption policy.
type PrepareShareOptions struct {
	All          bool   // select every value, sorted by name, as an environment bundle
	Title        string // environment path when All is true; ignored otherwise
	Note         string
	WithPassword bool
}

// PreparedShare contains ciphertext and independent, ordered names for labels
// and auditing. It retains no plaintext values.
type PreparedShare struct {
	Sealed Sealed
	Names  []string
}

// PrepareErrorKind identifies validation failures without prescribing how CLI
// and HTTP callers display them or map them to status codes.
type PrepareErrorKind string

const (
	PrepareEmpty          PrepareErrorKind = "empty"
	PrepareTooMany        PrepareErrorKind = "too_many"
	PrepareDuplicateName  PrepareErrorKind = "duplicate_name"
	PrepareMissingValue   PrepareErrorKind = "missing_value"
	PrepareSecretTooLarge PrepareErrorKind = "secret_too_large"
	PrepareBundleTooLarge PrepareErrorKind = "bundle_too_large"
)

// PrepareError provides the offending name for per-secret failures. Other
// payload validation and encryption errors are returned directly by Seal.
type PrepareError struct {
	Kind PrepareErrorKind
	Name string
}

func (e *PrepareError) Error() string {
	switch e.Kind {
	case PrepareEmpty:
		return "share must contain at least one secret"
	case PrepareTooMany:
		return fmt.Sprintf("cannot share more than %d secrets", MaxBundleSecrets)
	case PrepareDuplicateName:
		return fmt.Sprintf("duplicate secret name %q", e.Name)
	case PrepareMissingValue:
		return fmt.Sprintf("missing secret value for %q", e.Name)
	case PrepareSecretTooLarge:
		return "secret exceeds 1 MiB"
	case PrepareBundleTooLarge:
		return "combined secret values exceed 4 MiB"
	default:
		return "invalid share payload"
	}
}

// PrepareSharePayload validates and seals revealed values. Selected names retain
// their order; All ignores names and selects every value in sorted order. An All
// share requires a nonempty Title, which is truncated with TruncateTitle, and
// stays a v2 bundle even with one secret. A single selected secret uses v1.
//
// This function consumes every plaintext buffer in values, clearing all of them
// before returning on success or error (including unselected values). Callers
// must supply disposable revealed copies. The map and names slice are not
// modified; returned Names is an independent copy. Callers remain responsible
// for selector/name validation before revealing and for their own audit labels.
func PrepareSharePayload(names []string, values map[string][]byte, opt PrepareShareOptions) (PreparedShare, error) {
	defer func() {
		for _, value := range values {
			clear(value)
		}
	}()
	if opt.All {
		names = make([]string, 0, len(values))
		for name := range values {
			names = append(names, name)
		}
		slices.Sort(names)
	} else {
		names = slices.Clone(names)
	}
	if len(names) == 0 {
		return PreparedShare{}, &PrepareError{Kind: PrepareEmpty}
	}
	if len(names) > MaxBundleSecrets {
		return PreparedShare{}, &PrepareError{Kind: PrepareTooMany}
	}
	payload := Payload{Note: opt.Note}
	if opt.All {
		if opt.Title == "" {
			return PreparedShare{}, fmt.Errorf("whole-environment share requires a title")
		}
		payload.Title = TruncateTitle(opt.Title)
	}
	seen := make(map[string]bool, len(names))
	total := 0
	for _, name := range names {
		if seen[name] {
			return PreparedShare{}, &PrepareError{Kind: PrepareDuplicateName, Name: name}
		}
		seen[name] = true
		value, ok := values[name]
		if !ok {
			return PreparedShare{}, &PrepareError{Kind: PrepareMissingValue, Name: name}
		}
		if len(value) > MaxSecretSize {
			return PreparedShare{}, &PrepareError{Kind: PrepareSecretTooLarge, Name: name}
		}
		total += len(value)
		if total > MaxPayloadSize {
			return PreparedShare{}, &PrepareError{Kind: PrepareBundleTooLarge}
		}
		payload.Secrets = append(payload.Secrets, SecretItem{Name: name, Value: value})
	}
	sealed, err := Seal(payload, opt.WithPassword)
	if err != nil {
		return PreparedShare{}, err
	}
	return PreparedShare{Sealed: sealed, Names: names}, nil
}
