package token

import (
	"github.com/fil-forge/ucantone/ucan"
)

// Signed is a UCAN that carries the bytes its issuer signed and the
// signature over them: an invocation, a delegation or a receipt.
type Signed interface {
	// SignedBytes returns the bytes the issuer signed over.
	SignedBytes() []byte
	// Signature is the signature of the issuer.
	Signature() ucan.Signature
}

// VerifySignature verifies a UCAN's signature against the literal
// signed-payload bytes preserved on decode. No reconstruction of the signing
// payload from typed fields — verification operates on the exact bytes the
// issuer signed, per the UCAN spec.
func VerifySignature(tok Signed, verifier ucan.Verifier) bool {
	return verifier.Verify(tok.SignedBytes(), tok.Signature().Bytes())
}
