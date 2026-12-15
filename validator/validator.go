// Package validator provides [validator.Validator], which can validate a
// [ucan.Invocation].
package validator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/ipld/datamodel"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/fil-forge/ucantone/ucan/token"
	verrs "github.com/fil-forge/ucantone/validator/errors"
	"github.com/fil-forge/ucantone/varsig/algorithm/nonstandard"
	"github.com/ipfs/go-cid"
)

// ValidateInvocation determines whether an [ucan.Invocation] is a valid request
// to execute a task. If an invocation is valid, its audience is expected to
// execute its task. If an invocation is invalid, its audience is expected to
// reject the request.
func ValidateInvocation(
	ctx context.Context,
	inv ucan.Invocation,
	options ...Option,
) error {
	cfg := makeCfg(options...)

	// To be valid, an invocation must be a valid token...
	err := ValidateToken(ctx, inv, withConfig(cfg))
	if err != nil {
		return err
	}

	// ...and have a valid proof chain...
	cap, err := capabilityFromProofChain(ctx, inv, cfg)
	if err != nil {
		return err
	}

	// ...and have the capability to perform its task under the proof chain.
	var mapArgs datamodel.Map
	err = mapArgs.UnmarshalCBOR(bytes.NewReader(inv.ArgumentsBytes()))
	if err != nil {
		return fmt.Errorf("decoding invocation arguments for capability check: %w", err)
	}
	err = cap.Allows(
		inv.Subject(),
		inv.Command(),
		mapArgs,
	)
	if err != nil {
		return err
	}

	return nil
}

// ValidateToken determines whether a [ucan.Token] is a valid UCAN token. To be
// valid, a token must have a valid signature from its issuer and be within its
// time bounds. An [ucan.Invocation] is a token, but has additional
// requirements. An invocation may be a valid token but still an invalid
// invocation, if its proof chain is insufficient.
func ValidateToken(
	ctx context.Context,
	tok ucan.Token,
	options ...Option,
) error {
	cfg := makeCfg(options...)

	// To be valid, a token must have a valid signature from its issuer...
	err := verifyTokenSignature(ctx, tok, cfg)
	if err != nil {
		return err
	}

	// ...and not be expired...
	err = ValidateNotExpired(tok, cfg.validationTime)
	if err != nil {
		return err
	}

	// ...and not be too early.
	if dlg, ok := tok.(ucan.Delegation); ok {
		// Currently, only delegations have a "not before" time bound in this
		// library. But the spec is unclear as to whether all tokens should have
		// them, so this check is left in this function for now.
		//
		// https://github.com/ucan-wg/invocation/issues/45
		err = ValidateNotTooEarly(dlg, cfg.validationTime)
		if err != nil {
			return err
		}
	}

	return nil
}

// ValidateReceipt determines whether a [ucan.Receipt] is a valid attestation
// by its issuer. To be valid, a receipt must have a valid signature from its
// issuer and not be expired.
//
// A receipt is an invocation of /ucan/assert/receipt on the wire, and its
// signature is verified as an invocation's is: it must be by a key the
// issuer's DID document authorizes to invoke. It does not say that the
// issuer is who should have run the task: compare [ucan.Receipt.Issuer] with
// the executor expected.
func ValidateReceipt(
	ctx context.Context,
	rcpt ucan.Receipt,
	options ...Option,
) error {
	cfg := makeCfg(options...)

	// To be valid, a receipt must have a valid signature from its issuer...
	err := verifyTokenSignature(ctx, rcpt, cfg)
	if err != nil {
		return err
	}

	// ...and not be expired.
	return ValidateNotExpired(rcpt, cfg.validationTime)
}

// Signed is what a UCAN offers for its signature to be verified. An
// invocation, a delegation and a receipt each do.
type Signed interface {
	verrs.Issued
	token.Signed
}

// Expiring is what a UCAN offers for its expiry to be checked. An invocation,
// a delegation and a receipt each do.
type Expiring = verrs.Expiring

// verifyTokenSignature verifies the token was signed by its issuer.
func verifyTokenSignature(ctx context.Context, tok Signed, cfg validationConfig) error {
	if tok.Signature().Header().SignatureAlgorithm() == nonstandard.NonStandard {
		// A non-standard signature is verified by the caller's own function,
		// which takes a token. A receipt is not one.
		t, ok := tok.(ucan.Token)
		if !ok {
			return verrs.NewUnverifiableSignatureError(tok, fmt.Errorf("no non-standard signature verifier for %T", tok))
		}
		return cfg.verifyNonStandardSignature(ctx, t, cfg.metadata)
	}

	doc, err := cfg.didResolver.Resolve(ctx, tok.Issuer())
	if err != nil {
		return err
	}

	// Look at the correct verification relationship in the DID Document.
	var verRel *did.VerificationRelationship
	switch tok.(type) {
	case ucan.Invocation:
		verRel = doc.CapabilityInvocation
	case ucan.Delegation:
		verRel = doc.CapabilityDelegation
	case ucan.Receipt:
		// A receipt is an invocation of /ucan/assert/receipt.
		verRel = doc.CapabilityInvocation
	default:
		return fmt.Errorf("unsupported token type: %T", tok)
	}

	// The capability relationships are optional (DID core §5.3): a document
	// that declares one restricts verification to the methods it lists — an
	// explicitly empty relationship therefore endorses nothing — while a
	// document that declares nothing authorizes all of its verification
	// methods, e.g. did:plc documents carry only verificationMethod.
	// [did.VerificationRelationship.All] draws that distinction. A
	// relationship that lists entries which fail to resolve to verification
	// methods is NOT silent: it restricts to those (unresolvable) methods and
	// must not widen to the full verificationMethod set.
	var vms []did.VerificationMethod
	if verRel == nil {
		// A document not built by [did.NewDocument] can have nil
		// relationships; nothing is declared, so all methods are authorized.
		if doc.VerificationMethods != nil {
			vms = doc.VerificationMethods.All()
		}
	} else {
		vms = verRel.All()
	}

	// Try each verification method, collecting rejection reasons for the error.
	// Every way a single method can fail (expired, revoked, unsupported type,
	// undecodable material, signature mismatch) is recorded against that method
	// and the search moves on: one method the verifier cannot use must never
	// veto another that it can. The call fails only when no method verifies.
	validationTime := time.Unix(int64(cfg.validationTime), 0)
	var rejections []verrs.VMRejection

	for _, vm := range vms {
		if vm.ExpiredAt(validationTime) {
			rejections = append(rejections, verrs.VMRejection{VM: vm, Reason: "expired"})
			continue
		}
		if vm.RevokedAt(validationTime) {
			rejections = append(rejections, verrs.VMRejection{VM: vm, Reason: "revoked"})
			continue
		}
		f, ok := cfg.verifierFactories[vm.Type]
		if !ok {
			rejections = append(rejections, verrs.VMRejection{VM: vm, Reason: "unsupported verification method type"})
			continue
		}
		v, err := f(ctx, vm.Material)
		if errors.Is(err, ErrNoVerifierFactory) {
			rejections = append(rejections, verrs.VMRejection{VM: vm, Reason: "unsupported verification method type"})
			continue
		}
		if err != nil {
			// A cancelled or expired context is an operational failure, not a
			// verdict on this method: propagate it so callers see the real cause.
			if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			// Otherwise the material could not be turned into a verifier
			// (unknown key code, malformed multibase, missing property). Reject
			// this method on its own; the document may carry a non-signing key
			// (e.g. an X25519 key-agreement key) next to the one that signed.
			rejections = append(rejections, verrs.VMRejection{VM: vm, Reason: fmt.Sprintf("unusable verification material: %v", err)})
			continue
		}
		if token.VerifySignature(tok, v) {
			return nil
		}
		rejections = append(rejections, verrs.VMRejection{VM: vm, Reason: "signature mismatch"})
	}

	return verrs.NewInvalidSignatureError(tok, rejections)
}

func capabilityFromProofChain(ctx context.Context, inv ucan.Invocation, cfg validationConfig) (Capability, error) {
	prfs := make([]ucan.Delegation, 0, len(inv.Proofs()))
	for _, p := range inv.Proofs() {
		prf, err := cfg.resolveProof(ctx, p)
		if err != nil {
			return Capability{}, err
		}
		prfs = append(prfs, prf)
	}

	currentAuthority := inv.Subject()
	currentCapability := NewCapability(inv.Subject())
	for i, prf := range prfs {
		if err := ValidateToken(ctx, prf, withConfig(cfg)); err != nil {
			return Capability{}, err
		}

		// The first proof must have a non-null subject (that is, may not be a
		// powerline delegation).
		//
		// https://github.com/ucan-wg/delegation#powerline
		if i == 0 && prf.Subject() == did.Undef {
			return Capability{}, verrs.NewInvalidClaimError("root delegation subject is null")
		}

		// Every proof's subject must match the invocation's subject, or be null
		// (a powerline delegation).
		if prf.Subject() != did.Undef && prf.Subject() != inv.Subject() {
			return Capability{}, verrs.NewSubjectAlignmentError(inv.Subject(), prf)
		}

		// Every proof's issuer must match the previous proof's audience (or the
		// invocation's subject, for the first proof).
		if prf.Issuer() != currentAuthority {
			return Capability{}, verrs.NewPrincipalAlignmentError(currentAuthority, prf)
		}

		currentAuthority = prf.Audience()
		var err error
		currentCapability, err = currentCapability.Attenuate(prf.Command(), prf.Policy())
		if err != nil {
			return Capability{}, err
		}
	}

	if currentAuthority != inv.Issuer() {
		if len(prfs) == 0 {
			// The spec fixtures call this out as a different error case from a
			// principal alignment error (`InvalidAudience`).
			return Capability{}, verrs.NewInvalidClaimError(fmt.Sprintf("invocation %s is not issued by subject and has no proofs", inv.Link()))
		}
		return Capability{}, verrs.NewPrincipalAlignmentError(currentAuthority, inv)
	}

	return currentCapability, nil
}

// ProofResolverFunc finds a delegation corresponding to an external proof link.
type ProofResolverFunc func(ctx context.Context, link cid.Cid) (ucan.Delegation, error)

// NonStandardSignatureVerifierFunc is used to verify signatures from
// non-standard signature algorithms. It can be passed into a UCAN validator in
// order to support delegations signed with non-standard signature algorithms.
type NonStandardSignatureVerifierFunc func(ctx context.Context, token ucan.Token, meta ucan.Container) error

// ProofUnavailable is a [ProofResolverFunc] that always fails.
func ProofUnavailable(ctx context.Context, p cid.Cid) (ucan.Delegation, error) {
	return nil, verrs.NewUnavailableProofError(p, errors.New("no proof resolver configured"))
}

// FailNonStandardSignatureVerification is a [NonStandardSignatureVerifierFunc]
// that always fails.
func FailNonStandardSignatureVerification(ctx context.Context, token ucan.Token, meta ucan.Container) error {
	return verrs.NewUnverifiableSignatureError(token, errors.New("no non-standard signature verifier configured"))
}

func ProofsFromContainer(c ucan.Container) ProofResolverFunc {
	return func(ctx context.Context, l cid.Cid) (ucan.Delegation, error) {
		prf, ok := c.Delegation(l)
		if !ok {
			return nil, verrs.NewUnavailableProofError(l, errors.New("proof not found in container"))
		}
		return prf, nil
	}
}

func ValidateNotExpired(token Expiring, now ucan.UnixTimestamp) error {
	exp := token.Expiration()
	if exp == nil {
		return nil
	}
	if *exp <= now {
		return verrs.NewExpiredError(token)
	}
	return nil
}

func ValidateNotTooEarly(dlg ucan.Delegation, now ucan.UnixTimestamp) error {
	nbf := dlg.NotBefore()
	if nbf == nil {
		return nil
	}
	if *nbf != 0 && now <= *nbf {
		return verrs.NewTooEarlyError(dlg)
	}
	return nil
}
