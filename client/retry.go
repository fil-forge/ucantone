package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"time"
)

const (
	// DefaultRetryBudget is how long a [RetryTransport] keeps retrying a
	// request when its Budget is unset.
	DefaultRetryBudget = 45 * time.Second
	// DefaultRetryFirstDelay is the delay before the first retry when
	// FirstDelay is unset.
	DefaultRetryFirstDelay = 500 * time.Millisecond
	// DefaultRetryMaxDelay caps the delay between retries when MaxDelay is
	// unset.
	DefaultRetryMaxDelay = 8 * time.Second
	// DefaultRetryJitter is the Jitter [WithRetry] uses unless given
	// [RetryJitter].
	DefaultRetryJitter = 0.5
)

// RetryTransport is an http.RoundTripper that sends a request again, with
// exponential backoff and jitter, while the answer is a 502, 503 or 504,
// whatever its content type, until its budget or the request's context runs
// out. These are the answers a load balancer gives while a service has no
// instance to route to, as during a deploy of a single-instance service.
//
// Every attempt sends the same bytes, so an invocation keeps its CID and a
// service that stores receipts can answer a repeat of a call it already ran.
// A 502 or 504 can come after the service ran the call, so use it only for
// invocations that are safe to repeat. An invocation that expires before the
// budget runs out fails on a late attempt as expired: give invocations sent
// through it an expiration past the budget.
//
// Once the budget is spent it returns the last answer, for the codec to
// report (see [transport.HTTPStatusError]).
type RetryTransport struct {
	// Base sends each attempt; nil means http.DefaultTransport.
	Base http.RoundTripper
	// Budget is how long to keep retrying; zero means DefaultRetryBudget.
	Budget time.Duration
	// FirstDelay is the delay before the first retry, doubling after each
	// one up to MaxDelay; zero means DefaultRetryFirstDelay and
	// DefaultRetryMaxDelay.
	FirstDelay time.Duration
	MaxDelay   time.Duration
	// Jitter is the share of each delay drawn at random, from 0 to 1: a
	// delay d becomes a random time between (1-Jitter)·d and d, so requests
	// that failed together do not all retry together. Zero keeps every delay
	// exact; values outside 0 to 1 count as the nearest bound, and NaN as 0.
	// WithRetry uses DefaultRetryJitter unless given [RetryJitter].
	Jitter float64

	// now, sleep and jitter are the test seams: sleep waits for d or until
	// ctx ends, jitter returns a random duration in [0, n).
	now    func() time.Time
	sleep  func(ctx context.Context, d time.Duration) error
	jitter func(n time.Duration) time.Duration
}

var _ http.RoundTripper = (*RetryTransport)(nil)

// WithRetry sends the client's requests through a [RetryTransport] wrapped
// around the transport of its HTTP client (see [WithHTTPClient]). With no
// options it uses the default delays and budget and DefaultRetryJitter;
// [RetryBudget], [RetryDelays] and [RetryJitter] change them.
func WithRetry(options ...RetryOption) HTTPOption {
	return func(cfg *httpClientConfig) {
		cfg.retry = options
		cfg.retrying = true
	}
}

// RetryOption changes a setting of the [RetryTransport] that [WithRetry]
// adds.
type RetryOption func(*RetryTransport)

// RetryBudget sets how long to keep retrying a request (RetryTransport.Budget).
func RetryBudget(budget time.Duration) RetryOption {
	return func(t *RetryTransport) {
		t.Budget = budget
	}
}

// RetryDelays sets the delay before the first retry and the most it doubles
// to (RetryTransport.FirstDelay and MaxDelay).
func RetryDelays(first, max time.Duration) RetryOption {
	return func(t *RetryTransport) {
		t.FirstDelay = first
		t.MaxDelay = max
	}
}

// RetryJitter sets the share of each delay drawn at random, from 0 to 1
// (RetryTransport.Jitter). Zero keeps every delay exact.
func RetryJitter(jitter float64) RetryOption {
	return func(t *RetryTransport) {
		t.Jitter = jitter
	}
}

// newRetryTransport is the RetryTransport WithRetry puts in front of base.
func newRetryTransport(base http.RoundTripper, options []RetryOption) *RetryTransport {
	t := &RetryTransport{Base: base, Jitter: DefaultRetryJitter}
	for _, opt := range options {
		opt(t)
	}
	return t
}

// RoundTrip implements http.RoundTripper.
func (t *RetryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := readBody(req)
	if err != nil {
		return nil, err
	}
	ctx := req.Context()
	budget := t.Budget
	if budget <= 0 {
		budget = DefaultRetryBudget
	}
	start := t.clock()
	for attempt := 1; ; attempt++ {
		res, err := t.base().RoundTrip(withBody(req, body))
		if err != nil || !isRetryable(res.StatusCode) {
			return res, err
		}
		delay := t.retryDelay(attempt)
		if t.clock().Sub(start)+delay > budget || t.pastDeadline(ctx, delay) {
			return res, nil
		}
		discard(res)
		if err := t.wait(ctx, delay); err != nil {
			return nil, fmt.Errorf("waiting to retry after HTTP status %d: %w", res.StatusCode, err)
		}
	}
}

// retryDelay is the wait after the n'th failed attempt: FirstDelay doubling
// up to MaxDelay, with the Jitter share of it drawn at random.
func (t *RetryTransport) retryDelay(n int) time.Duration {
	first, max := t.FirstDelay, t.MaxDelay
	if first <= 0 {
		first = DefaultRetryFirstDelay
	}
	if max <= 0 {
		max = DefaultRetryMaxDelay
	}
	d := min(first, max)
	for i := 1; i < n && d < max; i++ {
		d = min(2*d, max)
	}
	share := time.Duration(float64(d) * t.jitterShare())
	return d - share + t.random(share+1)
}

// jitterShare is Jitter within 0 to 1, with NaN as 0.
func (t *RetryTransport) jitterShare() float64 {
	if t.Jitter != t.Jitter || t.Jitter <= 0 {
		return 0
	}
	return min(t.Jitter, 1)
}

func (t *RetryTransport) base() http.RoundTripper {
	if t.Base != nil {
		return t.Base
	}
	return http.DefaultTransport
}

func (t *RetryTransport) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

func (t *RetryTransport) random(n time.Duration) time.Duration {
	if t.jitter != nil {
		return t.jitter(n)
	}
	return rand.N(n)
}

func (t *RetryTransport) wait(ctx context.Context, d time.Duration) error {
	if t.sleep != nil {
		return t.sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// pastDeadline reports whether waiting d would take ctx past its deadline.
func (t *RetryTransport) pastDeadline(ctx context.Context, d time.Duration) bool {
	deadline, ok := ctx.Deadline()
	return ok && deadline.Sub(t.clock()) < d
}

// readBody reads the whole request body, so each attempt can send it again.
// The client's codec writes the body through a pipe, which can be read once.
func readBody(req *http.Request) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	defer req.Body.Close()
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, fmt.Errorf("reading request body: %w", err)
	}
	return body, nil
}

// withBody is a copy of req that sends body.
func withBody(req *http.Request, body []byte) *http.Request {
	r := req.Clone(req.Context())
	if body == nil {
		r.Body = http.NoBody
		r.ContentLength = 0
		return r
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	return r
}

func isRetryable(status int) bool {
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// discard drains and closes the body of an answer that will be retried, so
// its connection can be reused. An error page is small; the drain is capped
// all the same.
func discard(res *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	_ = res.Body.Close()
}
