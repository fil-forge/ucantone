package client

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fil-forge/ucantone/execution"
	"github.com/fil-forge/ucantone/ipld/datamodel"
	"github.com/fil-forge/ucantone/server"
	"github.com/fil-forge/ucantone/testutil"
	"github.com/fil-forge/ucantone/transport"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/stretchr/testify/require"
)

// TestRetryTransportRidesOutAnErrorPage executes an invocation while a load
// balancer answers with its HTML 503 page, as during a deploy, and then lets
// the service answer.
func TestRetryTransportRidesOutAnErrorPage(t *testing.T) {
	gate := &errorPageGate{failures: 2, status: http.StatusServiceUnavailable}
	c, inv := retryingEchoClient(t, gate, instantRetry(t))

	_, err := c.Execute(execution.NewRequest(t.Context(), inv))

	require.NoError(t, err)
}

// TestRetryTransportResendsTheSameBytes pins that each attempt carries the
// same body, so the invocation keeps its CID.
func TestRetryTransportResendsTheSameBytes(t *testing.T) {
	gate := &errorPageGate{failures: 2, status: http.StatusBadGateway}
	c, inv := retryingEchoClient(t, gate, instantRetry(t))

	_, err := c.Execute(execution.NewRequest(t.Context(), inv))
	require.NoError(t, err)

	bodies := gate.recordedBodies()
	require.Equal(t, []string{bodies[0], bodies[0], bodies[0]}, bodies)
}

// TestRetryTransportReportsTheStatusOnceTheBudgetIsSpent pins what a caller
// sees when the service never comes back: the codec's status error.
func TestRetryTransportReportsTheStatusOnceTheBudgetIsSpent(t *testing.T) {
	gate := &errorPageGate{failures: 1000, status: http.StatusGatewayTimeout}
	c, inv := retryingEchoClient(t, gate, instantRetry(t))

	_, err := c.Execute(execution.NewRequest(t.Context(), inv))

	var statusErr *transport.HTTPStatusError
	require.ErrorAs(t, err, &statusErr)
	require.Equal(t, http.StatusGatewayTimeout, statusErr.StatusCode)
}

// TestRetryTransportLeavesOtherStatusesAlone pins that only 502, 503 and 504
// are retried.
func TestRetryTransportLeavesOtherStatusesAlone(t *testing.T) {
	gate := &errorPageGate{failures: 1000, status: http.StatusInternalServerError}
	c, inv := retryingEchoClient(t, gate, instantRetry(t))

	_, err := c.Execute(execution.NewRequest(t.Context(), inv))
	require.Error(t, err)

	require.Len(t, gate.recordedBodies(), 1)
}

// TestWithRetryRetries pins the option's wiring, with the real clock: one
// failure costs one short wait.
func TestWithRetryRetries(t *testing.T) {
	gate := &errorPageGate{failures: 1, status: http.StatusServiceUnavailable}
	inv := echoThrough(t, gate)
	c, err := NewHTTP(testutil.Must(url.Parse("http://localhost"))(t),
		WithHTTPClient(&http.Client{Transport: gate}),
		WithRetry(),
	)
	require.NoError(t, err)

	_, err = c.Execute(execution.NewRequest(t.Context(), inv))

	require.NoError(t, err)
}

// TestRetryTransportCoversADeploy pins the total wait with every delay at the
// short end of its jitter: it must outlast a deploy's gap (14 seconds
// observed on a single-instance service) with room to spare, and stay within
// the budget.
func TestRetryTransportCoversADeploy(t *testing.T) {
	var waited time.Duration
	rt := instantRetry(t)
	sleep := rt.sleep
	rt.sleep = func(ctx context.Context, d time.Duration) error {
		waited += d
		return sleep(ctx, d)
	}
	rt.Base = &errorPageGate{failures: 1000, status: http.StatusServiceUnavailable}

	res, err := rt.RoundTrip(newPost(t))
	require.NoError(t, err)
	defer res.Body.Close()

	require.True(t, waited >= 30*time.Second && waited <= DefaultRetryBudget, "waited %v", waited)
}

// TestRetryTransportStopsAtTheContextDeadline pins that no retry waits past
// the request's deadline.
func TestRetryTransportStopsAtTheContextDeadline(t *testing.T) {
	var waited time.Duration
	rt := instantRetry(t)
	sleep := rt.sleep
	rt.sleep = func(ctx context.Context, d time.Duration) error {
		waited += d
		return sleep(ctx, d)
	}
	rt.Base = &errorPageGate{failures: 1000, status: http.StatusServiceUnavailable}
	ctx, cancel := context.WithDeadline(t.Context(), rt.now().Add(3*time.Second))
	defer cancel()

	res, err := rt.RoundTrip(newPost(t).WithContext(ctx))
	require.NoError(t, err)
	defer res.Body.Close()

	require.Less(t, waited, 3*time.Second)
}

func TestRetryDelayJitter(t *testing.T) {
	cases := []struct {
		name     string
		attempt  int
		jitter   func(time.Duration) time.Duration
		expected time.Duration
	}{
		{"first retry, least jitter", 1, func(time.Duration) time.Duration { return 0 }, 250 * time.Millisecond},
		{"first retry, most jitter", 1, func(n time.Duration) time.Duration { return n - 1 }, 500 * time.Millisecond},
		{"capped retry, least jitter", 20, func(time.Duration) time.Duration { return 0 }, 4 * time.Second},
		{"capped retry, most jitter", 20, func(n time.Duration) time.Duration { return n - 1 }, 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &RetryTransport{jitter: tc.jitter}
			require.Equal(t, tc.expected, rt.retryDelay(tc.attempt))
		})
	}
}

// TestRetryDelayVaries pins that the real jitter spreads retries out.
func TestRetryDelayVaries(t *testing.T) {
	rt := &RetryTransport{}
	seen := map[time.Duration]bool{}
	for range 20 {
		seen[rt.retryDelay(3)] = true
	}
	require.Greater(t, len(seen), 1)
}

// instantRetry is a RetryTransport on a fake clock that each wait advances,
// with every delay at the short end of its jitter.
func instantRetry(t *testing.T) *RetryTransport {
	t.Helper()
	clock := time.Now()
	return &RetryTransport{
		now:    func() time.Time { return clock },
		jitter: func(time.Duration) time.Duration { return 0 },
		sleep: func(_ context.Context, d time.Duration) error {
			clock = clock.Add(d)
			return nil
		},
	}
}

// retryingEchoClient is a client whose requests go through rt, then gate,
// then an echo service, and an invocation addressed to that service.
func retryingEchoClient(t *testing.T, gate *errorPageGate, rt *RetryTransport) (*HTTPClient, ucan.Invocation) {
	t.Helper()
	inv := echoThrough(t, gate)
	rt.Base = gate
	c, err := NewHTTP(testutil.Must(url.Parse("http://localhost"))(t),
		WithHTTPClient(&http.Client{Transport: rt}))
	require.NoError(t, err)
	return c, inv
}

// echoThrough puts an echo service behind gate and returns an invocation
// addressed to it.
func echoThrough(t *testing.T, gate *errorPageGate) ucan.Invocation {
	t.Helper()
	service := testutil.RandomIssuer(t)
	srv := server.NewHTTP(service)
	srv.Handle(testutil.TestEchoCommand, func(req execution.Request, res execution.Response) error {
		return res.SetSuccess(testutil.ArgsMap(t, req.Invocation()))
	})
	gate.next = srv

	alice := testutil.RandomIssuer(t)
	inv, err := invocation.Invoke(alice, alice.DID(), testutil.TestEchoCommand, datamodel.Map{"message": "echo!"},
		invocation.WithAudience(service.DID()))
	require.NoError(t, err)
	return inv
}

// errorPageGate answers the first failures requests with status and an HTML
// page, and passes the rest to next. It records every request body.
type errorPageGate struct {
	failures int
	status   int
	next     http.RoundTripper

	mu     sync.Mutex
	bodies []string
}

func (g *errorPageGate) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	g.bodies = append(g.bodies, string(body))
	failing := len(g.bodies) <= g.failures
	g.mu.Unlock()
	if failing {
		return &http.Response{
			StatusCode: g.status,
			Header:     http.Header{"Content-Type": []string{"text/html"}},
			Body:       io.NopCloser(strings.NewReader("<html>" + http.StatusText(g.status) + "</html>")),
		}, nil
	}
	req.Body = io.NopCloser(strings.NewReader(string(body)))
	return g.next.RoundTrip(req)
}

func (g *errorPageGate) recordedBodies() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.bodies...)
}

func newPost(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://localhost", strings.NewReader("invocation"))
	require.NoError(t, err)
	return req
}
