package validator_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/did/key"
	edm "github.com/fil-forge/ucantone/errors/datamodel"
	"github.com/fil-forge/ucantone/ipld/datamodel"
	"github.com/fil-forge/ucantone/testutil"
	"github.com/fil-forge/ucantone/ucan/receipt"
	"github.com/fil-forge/ucantone/validator"
	verrs "github.com/fil-forge/ucantone/validator/errors"
)

func TestValidateReceipt(t *testing.T) {
	executor := testutil.RandomIssuer(t)
	ran := testutil.RandomCID(t)
	name := func(err error) string {
		var model edm.ErrorModel
		require.ErrorAs(t, err, &model)
		return model.ErrorName
	}

	t.Run("accepts a receipt signed by its issuer", func(t *testing.T) {
		rcpt, err := receipt.IssueOK(executor, ran, &datamodel.Map{})
		require.NoError(t, err)
		require.NoError(t, validator.ValidateReceipt(t.Context(), rcpt))

		failed, err := receipt.IssueErr(executor, ran, &datamodel.Map{})
		require.NoError(t, err)
		require.NoError(t, validator.ValidateReceipt(t.Context(), failed))
	})

	t.Run("accepts a receipt read from its bytes", func(t *testing.T) {
		issued, err := receipt.IssueOK(executor, ran, &datamodel.Map{})
		require.NoError(t, err)
		rcpt, err := receipt.Decode(issued.Bytes())
		require.NoError(t, err)
		require.NoError(t, validator.ValidateReceipt(t.Context(), rcpt))
	})

	t.Run("rejects a receipt that its issuer did not sign", func(t *testing.T) {
		rcpt, err := receipt.IssueOK(executor, ran, &datamodel.Map{})
		require.NoError(t, err)

		// The issuer's DID resolves to another key.
		other := testutil.RandomIssuer(t)
		resolver := did.ResolverFunc(func(ctx context.Context, _ did.DID) (did.Document, error) {
			return key.Resolver.Resolve(ctx, other.DID())
		})
		err = validator.ValidateReceipt(t.Context(), rcpt, validator.WithDIDResolver(resolver))
		require.Equal(t, verrs.InvalidSignatureErrorName, name(err))
	})

	t.Run("uses the issuer's keys for invoking", func(t *testing.T) {
		rcpt, err := receipt.IssueOK(executor, ran, &datamodel.Map{})
		require.NoError(t, err)

		// The issuer's document lists its key for invoking only, then for
		// delegating only. A relationship that is declared empty endorses
		// no key.
		doc, err := key.Resolver.Resolve(t.Context(), executor.DID())
		require.NoError(t, err)
		encoded, err := json.Marshal(doc)
		require.NoError(t, err)
		with := func(emptied string) validator.Option {
			var fields map[string]any
			require.NoError(t, json.Unmarshal(encoded, &fields))
			fields[emptied] = []any{}
			changed, err := json.Marshal(fields)
			require.NoError(t, err)
			var d did.Document
			require.NoError(t, json.Unmarshal(changed, &d))
			return validator.WithDIDResolver(did.ResolverFunc(func(context.Context, did.DID) (did.Document, error) {
				return d, nil
			}))
		}

		require.NoError(t, validator.ValidateReceipt(t.Context(), rcpt, with("capabilityDelegation")))
		err = validator.ValidateReceipt(t.Context(), rcpt, with("capabilityInvocation"))
		require.Equal(t, verrs.InvalidSignatureErrorName, name(err))
	})

	t.Run("names the receipt that has expired", func(t *testing.T) {
		rcpt, err := receipt.IssueOK(executor, ran, &datamodel.Map{}, receipt.WithExpiration(now-1))
		require.NoError(t, err)
		err = validator.ValidateReceipt(t.Context(), rcpt, validator.WithValidationTime(now))
		require.ErrorContains(t, err, "receipt")
		require.ErrorContains(t, err, rcpt.Link().String())
	})

	t.Run("rejects a receipt that has expired", func(t *testing.T) {
		rcpt, err := receipt.IssueOK(executor, ran, &datamodel.Map{}, receipt.WithExpiration(now-1))
		require.NoError(t, err)
		err = validator.ValidateReceipt(t.Context(), rcpt, validator.WithValidationTime(now))
		require.Equal(t, verrs.ExpiredErrorName, name(err))

		// It was valid until then.
		require.NoError(t, validator.ValidateReceipt(t.Context(), rcpt, validator.WithValidationTime(now-2)))
	})
}
