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
// A response that is not 2xx and yields no container, such as a load
// balancer's HTML error page, fails with an [*HTTPStatusError]. A non-2xx
// DAG-CBOR response that decodes is returned like a 2xx one, so the receipts
// it carries reach the caller.
func (h *HTTPOutboundCodec) Decode(r *http.Response) (ucan.Container, error) {
	contentType := r.Header.Get("Content-Type")
	if contentType != dagcbor.ContentType {
		closeBody(r)
		if !isSuccess(r.StatusCode) {
			return nil, &HTTPStatusError{StatusCode: r.StatusCode, ContentType: contentType}
		}
		return nil, fmt.Errorf("invalid content type %q, expected %q", contentType, dagcbor.ContentType)
	}
	ct := container.Container{}
	if err := ct.UnmarshalCBOR(r.Body); err != nil {
		closeBody(r)
		if !isSuccess(r.StatusCode) {
			return nil, &HTTPStatusError{StatusCode: r.StatusCode, ContentType: contentType}
		}
		return nil, fmt.Errorf("unmarshaling response container: %w", err)
	}
	return &HTTPResponseContainer{Container: &ct, Response: r}, nil
}

// HTTPStatusError is the error for an HTTP response that is not 2xx and
// carries no UCAN container, such as a proxy's 502 while the service behind
// it restarts. It keeps the status, so a caller can tell a service that is
// down from a request that is wrong. Codecs return it as a pointer; test for
// it with errors.As.
type HTTPStatusError struct {
	StatusCode  int
	ContentType string
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("unexpected HTTP status %d %s (content type %q)",
		e.StatusCode, http.StatusText(e.StatusCode), e.ContentType)
}

// isSuccess reports whether status is 2xx. A response with no status set, as
// built by hand in tests, counts as a success.
func isSuccess(status int) bool {
	return status == 0 || (status >= 200 && status <= 299)
}

func closeBody(r *http.Response) {
	if r.Body != nil {
		_ = r.Body.Close()
	}
}
