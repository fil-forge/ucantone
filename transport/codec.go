package transport

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/fil-forge/ucantone/ipld/codec/dagcbor"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/fil-forge/ucantone/ucan/container"
)

var (
	DefaultHTTPInboundCodec  = &HTTPInboundCodec{}
	DefaultHTTPOutboundCodec = &HTTPOutboundCodec{}
)

type HTTPInboundCodec struct{}

var _ InboundCodec[*http.Request, *http.Response] = (*HTTPInboundCodec)(nil)

func (h *HTTPInboundCodec) Decode(r *http.Request) (ucan.Container, error) {
	if r.Header.Get("Content-Type") != dagcbor.ContentType {
		return nil, fmt.Errorf("invalid content type %q, expected %q", r.Header.Get("Content-Type"), dagcbor.ContentType)
	}
	ct := container.Container{}
	if err := ct.UnmarshalCBOR(r.Body); err != nil {
		return nil, fmt.Errorf("unmarshaling request container: %w", err)
	}
	return &ct, nil
}

func (h *HTTPInboundCodec) Encode(c ucan.Container) (*http.Response, error) {
	ct, ok := c.(*container.Container)
	if !ok {
		ct = container.New(
			container.WithInvocations(c.Invocations()...),
			container.WithDelegations(c.Delegations()...),
			container.WithReceipts(c.Receipts()...),
		)
	}
	r, w := io.Pipe()
	go func() {
		err := ct.MarshalCBOR(w)
		w.CloseWithError(err)
	}()
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Body:       r,
		Header:     http.Header{},
	}
	resp.Header.Set("Content-Type", dagcbor.ContentType)
	return resp, nil
}

type HTTPResponseContainer struct {
	ucan.Container
	Response *http.Response
}

// Close releases the response body the container was decoded from, and with
// it the underlying connection. The body is fully consumed by decoding, so
// this is the only thing left to do with it.
func (c *HTTPResponseContainer) Close() error {
	if c.Response == nil || c.Response.Body == nil {
		return nil
	}
	return c.Response.Body.Close()
}

type HTTPOutboundCodec struct{}

var _ OutboundCodec[*http.Request, *http.Response] = (*HTTPOutboundCodec)(nil)

func (h *HTTPOutboundCodec) Encode(ctx context.Context, c ucan.Container) (*http.Request, error) {
	ct, ok := c.(*container.Container)
	if !ok {
		ct = container.New(
			container.WithInvocations(c.Invocations()...),
			container.WithDelegations(c.Delegations()...),
			container.WithReceipts(c.Receipts()...),
		)
	}
	// The body is buffered rather than streamed so the request has a
	// GetBody: net/http needs it to resend a request on a new connection,
	// as after an HTTP/2 GOAWAY, once the body has been written.
	var body bytes.Buffer
	if err := ct.MarshalCBOR(&body); err != nil {
		return nil, fmt.Errorf("marshaling request container: %w", err)
	}
	// The URL is the transport's to set.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "", bytes.NewReader(body.Bytes()))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", dagcbor.ContentType)
	return req, nil
}

// Decode reads a container from the response body. On success the returned
// [HTTPResponseContainer] owns the body and the caller closes it; on failure
// the body is closed here, since the caller never receives anything to close.
func (h *HTTPOutboundCodec) Decode(r *http.Response) (ucan.Container, error) {
	if r.Header.Get("Content-Type") != dagcbor.ContentType {
		closeBody(r)
		return nil, fmt.Errorf("invalid content type %q, expected %q", r.Header.Get("Content-Type"), dagcbor.ContentType)
	}
	ct := container.Container{}
	if err := ct.UnmarshalCBOR(r.Body); err != nil {
		closeBody(r)
		return nil, fmt.Errorf("unmarshaling response container: %w", err)
	}
	return &HTTPResponseContainer{Container: &ct, Response: r}, nil
}

func closeBody(r *http.Response) {
	if r.Body != nil {
		_ = r.Body.Close()
	}
}
