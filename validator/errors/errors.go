package errors

import (
	"fmt"
	"strings"
	"time"

	"github.com/ipfs/go-cid"

	"github.com/fil-forge/ucantone/did"
	edm "github.com/fil-forge/ucantone/errors/datamodel"
	"github.com/fil-forge/ucantone/ucan"
)

const UnavailableProofErrorName = "UnavailableProof"

func NewUnavailableProofError(p cid.Cid, cause error) edm.ErrorModelWithCause {
	return edm.ErrorModelWithCause{
		ErrorName: UnavailableProofErrorName,
		Message:   fmt.Sprintf("linked proof %q could not be resolved", p),
		Cause:     cause,
	}
}

const DIDKeyResolutionErrorName = "DIDKeyResolutionError"

func NewDIDKeyResolutionError(d did.DID, cause error) edm.ErrorModelWithCause {
	return edm.ErrorModelWithCause{
		ErrorName: DIDKeyResolutionErrorName,
		Message:   fmt.Sprintf("unable to resolve %q key", d),
		Cause:     cause,
	}
}

const ExpiredErrorName = "Expired"

// Expiring is a UCAN that can expire: an invocation, a delegation or a
// receipt.
type Expiring interface {
	// Link is the link of the UCAN.
	Link() cid.Cid
	// Expiration is the time at which the UCAN stops being valid, or nil
	// when it does not expire.
	Expiration() *ucan.UnixTimestamp
}

// Issued is a UCAN that names who issued it: an invocation, a delegation or
// a receipt.
type Issued interface {
	// Link is the link of the UCAN.
	Link() cid.Cid
	// Issuer is the DID of the principal that signed the UCAN.
	Issuer() did.DID
}

func NewExpiredError(t Expiring) edm.ErrorModel {
	var name string
	switch t.(type) {
	case ucan.Invocation:
		name = "invocation"
	case ucan.Receipt:
		name = "receipt"
	default:
		name = "proof"
	}
	return edm.ErrorModel{
		ErrorName: ExpiredErrorName,
		Message:   fmt.Sprintf("%s %q has expired on %s", name, t.Link(), time.Unix(int64(*t.Expiration()), 0).Format(time.RFC3339)),
	}
}

const TooEarlyErrorName = "TooEarly"

func NewTooEarlyError(t ucan.Delegation) edm.ErrorModel {
	return edm.ErrorModel{
		ErrorName: TooEarlyErrorName,
		Message:   fmt.Sprintf("proof %q is not valid before %s", t.Link(), time.Unix(int64(*t.NotBefore()), 0).Format(time.RFC3339)),
	}
}

const InvalidSignatureErrorName = "InvalidSignature"

// VMRejection records a verification method that was tried and the reason it
// did not produce a valid signature.
type VMRejection struct {
	VM     did.VerificationMethod
	Reason string
}

func NewInvalidSignatureError(token Issued, rejections []VMRejection) edm.ErrorModel {
	issuer := token.Issuer()
	var message strings.Builder
	message.WriteString(strings.Join([]string{
		fmt.Sprintf("proof %q does not have a valid signature from %q", token.Link(), issuer),
		"  ℹ️ Tried these verification methods:",
	}, "\n"))
	for _, r := range rejections {
		fmt.Fprintf(&message, "\n    - %s: %s", r.VM.ID, r.Reason)
	}
	return edm.ErrorModel{
		ErrorName: InvalidSignatureErrorName,
		Message:   message.String(),
	}
}

const UnverifiableSignatureErrorName = "UnverifiableSignature"

func NewUnverifiableSignatureError(token Issued, cause error) edm.ErrorModelWithCause {
	issuer := token.Issuer()
	return edm.ErrorModelWithCause{
		ErrorName: UnverifiableSignatureErrorName,
		Message:   fmt.Sprintf("proof %q issued by %q cannot be verified", token.Link(), issuer),
		Cause:     cause,
	}
}

const PrincipalAlignmentErrorName = "InvalidAudience"

func NewPrincipalAlignmentError(expectedIssuer did.DID, tok ucan.Token) edm.ErrorModel {
	switch t := tok.(type) {
	case ucan.Delegation:
		return edm.ErrorModel{
			ErrorName: PrincipalAlignmentErrorName,
			Message:   fmt.Sprintf("delegation %q issuer is %q not %q", t.Link(), expectedIssuer, t.Issuer()),
		}
	case ucan.Invocation:
		return edm.ErrorModel{
			ErrorName: PrincipalAlignmentErrorName,
			Message:   fmt.Sprintf("invocation %q issuer is %q not %q", t.Link(), expectedIssuer, t.Issuer()),
		}
	default:
		panic(fmt.Sprintf("unexpected token type: %T", tok))
	}
}

const SubjectAlignmentErrorName = "InvalidSubject"

func NewSubjectAlignmentError(expectedSubject did.DID, dlg ucan.Delegation) edm.ErrorModel {
	return edm.ErrorModel{
		ErrorName: SubjectAlignmentErrorName,
		Message:   fmt.Sprintf("delegation %q subject is %q not %q", dlg.Link(), dlg.Subject(), expectedSubject),
	}
}

const MalformedArgumentsErrorName = "MalformedArguments"

func NewMalformedArgumentsError(cmd ucan.Command, cause error) edm.ErrorModelWithCause {
	return edm.ErrorModelWithCause{
		ErrorName: MalformedArgumentsErrorName,
		Message:   fmt.Sprintf("malformed arguments for command %q", cmd),
		Cause:     cause,
	}
}

const InvalidClaimErrorName = "InvalidClaim"

func NewInvalidClaimError(msg string) edm.ErrorModel {
	return edm.ErrorModel{
		ErrorName: InvalidClaimErrorName,
		Message:   msg,
	}
}

const AttenuationErrorName = "ImpossibleAttenuation"

func NewAttenuationError(currentCmd, newCmd ucan.Command) edm.ErrorModel {
	return edm.ErrorModel{
		ErrorName: AttenuationErrorName,
		Message:   fmt.Sprintf("cannot attenuate capability from command %s to command %s", currentCmd, newCmd),
	}
}
