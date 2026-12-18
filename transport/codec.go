package transport

import (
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
	// The URL is the transport's to set.
	r, w := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "", r)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", dagcbor.ContentType)
	go func() {
		err := ct.MarshalCBOR(w)
		w.CloseWithError(err)
	}()
	return req, nil
}

// Decode reads a container from the response body. On success the returned
// [HTTPResponseContainer] owns the body and the caller closes it; on failure
// the body is closed here, since the caller never receives anything to close.
//
// A response that is neither 2xx nor DAG-CBOR, such as a load balancer's HTML
// error page, fails with an [*HTTPStatusError] naming its status, which
// callers can test for with errors.As.
func (h *HTTPOutboundCodec) Decode(r *http.Response) (ucan.Container, error) {
	if r.Header.Get("Content-Type") != dagcbor.ContentType {
		closeBody(r)
		if r.StatusCode != 0 && (r.StatusCode < 200 || r.StatusCode > 299) {
			return nil, &HTTPStatusError{StatusCode: r.StatusCode, ContentType: r.Header.Get("Content-Type")}
		}
		return nil, fmt.Errorf("invalid content type %q, expected %q", r.Header.Get("Content-Type"), dagcbor.ContentType)
	}
	ct := container.Container{}
	if err := ct.UnmarshalCBOR(r.Body); err != nil {
		closeBody(r)
		return nil, fmt.Errorf("unmarshaling response container: %w", err)
	}
	return &HTTPResponseContainer{Container: &ct, Response: r}, nil
}

// HTTPStatusError is the error for a response that is neither 2xx nor
// DAG-CBOR, which carries no UCAN container to decode.
type HTTPStatusError struct {
	StatusCode  int
	ContentType string
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("unexpected HTTP status %d %s (content type %q)",
		e.StatusCode, http.StatusText(e.StatusCode), e.ContentType)
}

func closeBody(r *http.Response) {
	if r.Body != nil {
		_ = r.Body.Close()
	}
}
