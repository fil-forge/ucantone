package transport_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/fil-forge/ucantone/ipld/codec/dagcbor"
	"github.com/fil-forge/ucantone/ipld/datamodel"
	"github.com/fil-forge/ucantone/testutil"
	"github.com/fil-forge/ucantone/transport"
	"github.com/fil-forge/ucantone/ucan/command"
	"github.com/fil-forge/ucantone/ucan/container"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/fil-forge/ucantone/ucan/receipt"
	"github.com/stretchr/testify/require"
)

func TestHTTPInboundCodec(t *testing.T) {
	alice := testutil.RandomIssuer(t)
	bob := testutil.RandomIssuer(t)
	service := testutil.RandomIssuer(t)

	cmd, err := command.Parse("/console/log")
	require.NoError(t, err)

	del, err := delegation.Delegate(alice, bob.DID(), alice.DID(), cmd)
	require.NoError(t, err)

	args := datamodel.Map{"message": "test"}
	inv, err := invocation.Invoke(bob, alice.DID(), cmd, args, invocation.WithAudience(service.DID()))
	require.NoError(t, err)

	rec, err := receipt.IssueOK(
		service,
		inv.Task().Link(),
		datamodel.Map{},
	)
	require.NoError(t, err)

	t.Run("decode", func(t *testing.T) {
		ct := container.New(container.WithDelegations(del), container.WithInvocations(inv))

		ctBytes, err := container.Encode(container.Raw, ct)
		require.NoError(t, err)

		r := http.Request{
			Header: http.Header{},
			Body:   io.NopCloser(bytes.NewReader(ctBytes[1:])),
		}
		r.Header.Set("Content-Type", dagcbor.ContentType)

		dct, err := transport.DefaultHTTPInboundCodec.Decode(&r)
		require.NoError(t, err)

		require.Len(t, dct.Invocations(), 1)
		require.Len(t, dct.Delegations(), 1)
		require.Equal(t, inv.Link(), dct.Invocations()[0].Link())
		require.Equal(t, del.Link(), dct.Delegations()[0].Link())
	})

	t.Run("decode invalid content type", func(t *testing.T) {
		ct := container.New(container.WithDelegations(del), container.WithInvocations(inv))

		ctBytes, err := container.Encode(container.Raw, ct)
		require.NoError(t, err)

		r := http.Request{
			Header: http.Header{},
			Body:   io.NopCloser(bytes.NewReader(ctBytes[1:])),
		}
		r.Header.Set("Content-Type", "application/json")

		_, err = transport.DefaultHTTPInboundCodec.Decode(&r)
		require.Error(t, err)
		require.ErrorContains(t, err, "invalid content type")
	})

	t.Run("decode body read error", func(t *testing.T) {
		r := http.Request{
			Header: http.Header{},
			Body:   io.NopCloser(iotest.ErrReader(errors.New("read error"))),
		}
		r.Header.Set("Content-Type", dagcbor.ContentType)

		_, err = transport.DefaultHTTPInboundCodec.Decode(&r)
		require.Error(t, err)
		require.ErrorContains(t, err, "unmarshaling request")
	})

	t.Run("decode invalid body", func(t *testing.T) {
		r := http.Request{
			Header: http.Header{},
			Body:   io.NopCloser(bytes.NewReader([]byte{})),
		}
		r.Header.Set("Content-Type", dagcbor.ContentType)

		_, err = transport.DefaultHTTPInboundCodec.Decode(&r)
		require.Error(t, err)
		require.ErrorContains(t, err, "unmarshaling request")
	})

	t.Run("encode", func(t *testing.T) {
		ct := container.New(container.WithReceipts(rec))

		r, err := transport.DefaultHTTPInboundCodec.Encode(ct)
		require.NoError(t, err)

		dct := container.Container{}
		err = dct.UnmarshalCBOR(r.Body)
		require.NoError(t, err)

		require.Len(t, dct.Receipts(), 1)
		require.Equal(t, rec.Link(), dct.Receipts()[0].Link())
	})
}

func TestHTTPOutboundCodec(t *testing.T) {
	alice := testutil.RandomIssuer(t)
	bob := testutil.RandomIssuer(t)
	service := testutil.RandomIssuer(t)

	cmd, err := command.Parse("/console/log")
	require.NoError(t, err)

	del, err := delegation.Delegate(alice, bob.DID(), alice.DID(), cmd)
	require.NoError(t, err)

	args := datamodel.Map{"message": "test"}
	inv, err := invocation.Invoke(bob, alice.DID(), cmd, args, invocation.WithAudience(service.DID()))
	require.NoError(t, err)

	rec, err := receipt.IssueOK(
		service,
		inv.Task().Link(),
		datamodel.Map{},
	)
	require.NoError(t, err)

	t.Run("encode", func(t *testing.T) {
		ct := container.New(container.WithDelegations(del), container.WithInvocations(inv))

		type key struct{}
		ctx := context.WithValue(t.Context(), key{}, "caller")
		r, err := transport.DefaultHTTPOutboundCodec.Encode(ctx, ct)
		require.NoError(t, err)
		require.Equal(t, "caller", r.Context().Value(key{}))

		dct := container.Container{}
		err = dct.UnmarshalCBOR(r.Body)
		require.NoError(t, err)

		require.Len(t, dct.Invocations(), 1)
		require.Len(t, dct.Delegations(), 1)
		require.Equal(t, inv.Link(), dct.Invocations()[0].Link())
		require.Equal(t, del.Link(), dct.Delegations()[0].Link())
	})

	t.Run("decode", func(t *testing.T) {
		ct := container.New(container.WithReceipts(rec))

		ctBytes, err := container.Encode(container.Raw, ct)
		require.NoError(t, err)

		r := http.Response{
			Header: http.Header{},
			Body:   io.NopCloser(bytes.NewReader(ctBytes[1:])),
		}
		r.Header.Set("Content-Type", dagcbor.ContentType)

		dct, err := transport.DefaultHTTPOutboundCodec.Decode(&r)
		require.NoError(t, err)

		require.Len(t, dct.Receipts(), 1)
		require.Equal(t, rec.Link(), dct.Receipts()[0].Link())
	})

	t.Run("decode invalid content type", func(t *testing.T) {
		ct := container.New(container.WithReceipts(rec))

		ctBytes, err := container.Encode(container.Raw, ct)
		require.NoError(t, err)

		body := &closeRecorder{Reader: bytes.NewReader(ctBytes)}
		r := http.Response{
			Header: http.Header{},
			Body:   body,
		}
		r.Header.Set("Content-Type", "application/json")

		_, err = transport.DefaultHTTPOutboundCodec.Decode(&r)
		require.Error(t, err)
		require.ErrorContains(t, err, "invalid content type")
		require.True(t, body.closed, "body must be closed when decoding fails")
	})

	t.Run("decode body read error", func(t *testing.T) {
		body := &closeRecorder{Reader: iotest.ErrReader(errors.New("read error"))}
		r := http.Response{
			Header: http.Header{},
			Body:   body,
		}
		r.Header.Set("Content-Type", dagcbor.ContentType)

		_, err = transport.DefaultHTTPOutboundCodec.Decode(&r)
		require.Error(t, err)
		require.ErrorContains(t, err, "unmarshaling response")
		require.True(t, body.closed, "body must be closed when decoding fails")
	})

	t.Run("decode invalid body", func(t *testing.T) {
		body := &closeRecorder{Reader: bytes.NewReader([]byte{})}
		r := http.Response{
			Header: http.Header{},
			Body:   body,
		}
		r.Header.Set("Content-Type", dagcbor.ContentType)

		_, err = transport.DefaultHTTPOutboundCodec.Decode(&r)
		require.Error(t, err)
		require.ErrorContains(t, err, "unmarshaling response")
		require.True(t, body.closed, "body must be closed when decoding fails")
	})

	statusCases := []struct {
		name        string
		status      int
		contentType string
		body        string
	}{
		{"an HTML 503 page", http.StatusServiceUnavailable, "text/html", "<html>503 Service Temporarily Unavailable</html>"},
		{"a 502 with no content type", http.StatusBadGateway, "", ""},
		{"a 500 with an empty DAG-CBOR body", http.StatusInternalServerError, dagcbor.ContentType, ""},
	}
	for _, tc := range statusCases {
		t.Run("decode "+tc.name+" fails with its status", func(t *testing.T) {
			r := statusResponse(tc.status, tc.contentType, strings.NewReader(tc.body))

			_, err := transport.DefaultHTTPOutboundCodec.Decode(r)

			var statusErr *transport.HTTPStatusError
			require.ErrorAs(t, err, &statusErr)
			require.Equal(t, &transport.HTTPStatusError{StatusCode: tc.status, ContentType: tc.contentType}, statusErr)
		})
		t.Run("decode "+tc.name+" closes the body", func(t *testing.T) {
			body := &closeRecorder{Reader: strings.NewReader(tc.body)}
			r := statusResponse(tc.status, tc.contentType, body)

			_, _ = transport.DefaultHTTPOutboundCodec.Decode(r)

			require.True(t, body.closed, "body must be closed when decoding fails")
		})
	}

	t.Run("decode a 200 with the wrong content type keeps the content type error", func(t *testing.T) {
		r := statusResponse(http.StatusOK, "text/html", strings.NewReader("<html></html>"))

		_, err := transport.DefaultHTTPOutboundCodec.Decode(r)

		require.EqualError(t, err, `invalid content type "text/html", expected "application/vnd.ipld.dag-cbor"`)
	})

	t.Run("decode a non-2xx DAG-CBOR container returns its receipts", func(t *testing.T) {
		ctBytes, err := container.Encode(container.Raw, container.New(container.WithReceipts(rec)))
		require.NoError(t, err)
		r := statusResponse(http.StatusNotFound, dagcbor.ContentType, bytes.NewReader(ctBytes[1:]))

		dct, err := transport.DefaultHTTPOutboundCodec.Decode(r)
		require.NoError(t, err)

		require.Equal(t, rec.Link(), dct.Receipts()[0].Link())
	})
}

func TestHTTPStatusErrorMessage(t *testing.T) {
	err := &transport.HTTPStatusError{StatusCode: http.StatusServiceUnavailable, ContentType: "text/html"}

	require.EqualError(t, err, `unexpected HTTP status 503 Service Unavailable (content type "text/html")`)
}

func statusResponse(status int, contentType string, body io.Reader) *http.Response {
	r := &http.Response{
		StatusCode: status,
		Header:     http.Header{},
		Body:       io.NopCloser(body),
	}
	if closer, ok := body.(io.ReadCloser); ok {
		r.Body = closer
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return r
}

// closeRecorder is a response body that remembers whether it was closed.
type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}
