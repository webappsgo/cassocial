package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxClientRetryDelay = 30 * time.Second

func resolveClientRetrySettings(environmentAttempts, environmentDelay string, configuredAttempts *int, configuredDelay string) (int, time.Duration, error) {
	attempts := 3
	if configuredAttempts != nil {
		attempts = *configuredAttempts
	}
	if strings.TrimSpace(environmentAttempts) != "" {
		parsed, err := strconv.Atoi(strings.TrimSpace(environmentAttempts))
		if err != nil {
			return 0, 0, fmt.Errorf("invalid server retry count %q; expected a non-negative integer", environmentAttempts)
		}
		attempts = parsed
	}
	if attempts < 0 {
		return 0, 0, fmt.Errorf("server retry count must not be negative")
	}

	delayValue := strings.TrimSpace(environmentDelay)
	if delayValue == "" {
		delayValue = strings.TrimSpace(configuredDelay)
	}
	if delayValue == "" {
		return attempts, time.Second, nil
	}
	delay, err := time.ParseDuration(delayValue)
	if err != nil || delay < 0 {
		return 0, 0, fmt.Errorf("invalid server retry delay %q; use a non-negative duration such as 1s", delayValue)
	}
	return attempts, delay, nil
}

func (c *client) sendWithRetry(request *http.Request) (*http.Response, error) {
	attempts := c.retryAttempts + 1
	if attempts < 1 {
		attempts = 1
	}
	var lastResponse *http.Response
	var lastError error
	for attempt := 0; attempt < attempts; attempt++ {
		if request.Context().Err() != nil {
			return nil, request.Context().Err()
		}
		replay, err := cloneReplayableRequest(request)
		if err != nil {
			return nil, err
		}
		response, requestErr := c.http.Do(replay)
		lastResponse, lastError = response, requestErr
		retryable := isRetryableClientTransportError(requestErr) || (response != nil && isRetryableClientStatus(response.StatusCode))
		requestCanRetry := retryableRequest(request) || request.Method == http.MethodPost && isRetryableClientPreSendError(requestErr)
		if !retryable || !requestCanRetry || attempt+1 >= attempts {
			return response, requestErr
		}
		if request.Context().Err() != nil {
			if response != nil {
				_ = response.Body.Close()
			}
			return nil, request.Context().Err()
		}
		delay := clientRetryDelay(c.retryDelay, attempt, response)
		if deadline, ok := request.Context().Deadline(); ok && time.Until(deadline) < delay {
			if response != nil {
				_ = response.Body.Close()
			}
			return lastResponse, lastError
		}
		if response != nil {
			_ = response.Body.Close()
		}
		if err := c.waitBeforeRetry(request.Context(), delay); err != nil {
			return nil, err
		}
	}
	return lastResponse, lastError
}

func isRetryableClientPreSendError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var requestError *url.Error
	if !errors.As(err, &requestError) || requestError.Err == nil {
		return false
	}
	var dnsError *net.DNSError
	var certificateError *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var recordError *tls.RecordHeaderError
	var alertError tls.AlertError
	return errors.As(requestError.Err, &dnsError) || errors.Is(requestError.Err, syscall.ECONNREFUSED) ||
		errors.As(requestError.Err, &certificateError) || errors.As(requestError.Err, &unknownAuthority) ||
		errors.As(requestError.Err, &recordError) || errors.As(requestError.Err, &alertError)
}

func cloneReplayableRequest(request *http.Request) (*http.Request, error) {
	clone := request.Clone(request.Context())
	if request.Body == nil {
		return clone, nil
	}
	if request.GetBody == nil {
		return nil, fmt.Errorf("request body cannot be replayed")
	}
	body, err := request.GetBody()
	if err != nil {
		return nil, err
	}
	clone.Body = body
	return clone, nil
}

func retryableRequest(request *http.Request) bool {
	switch request.Method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
		return true
	case http.MethodPost:
		return strings.TrimSpace(request.Header.Get("Idempotency-Key")) != ""
	default:
		return false
	}
}

func isRetryableClientStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func clientRetryDelay(base time.Duration, retryIndex int, response *http.Response) time.Duration {
	if response != nil {
		if retryAfter := strings.TrimSpace(response.Header.Get("Retry-After")); retryAfter != "" {
			if seconds, err := strconv.Atoi(retryAfter); err == nil {
				if seconds >= 0 {
					if int64(seconds) > int64((time.Duration(1<<63-1))/time.Second) {
						return time.Duration(1<<63 - 1)
					}
					return time.Duration(seconds) * time.Second
				}
			} else if when, err := http.ParseTime(retryAfter); err == nil {
				if wait := time.Until(when); wait > 0 {
					return wait
				}
				return 0
			}
		}
	}
	if base < 0 {
		base = 0
	}
	delay := base
	for range retryIndex {
		if delay >= maxClientRetryDelay/2 {
			return maxClientRetryDelay
		}
		delay *= 2
	}
	delay = capClientRetryDelay(delay)
	if delay == 0 {
		return 0
	}
	half := delay / 2
	return half + time.Duration(rand.Int64N(int64(delay-half)+1))
}

func capClientRetryDelay(delay time.Duration) time.Duration {
	if delay < 0 {
		return 0
	}
	if delay > maxClientRetryDelay {
		return maxClientRetryDelay
	}
	return delay
}

func (c *client) waitBeforeRetry(ctx context.Context, delay time.Duration) error {
	if c.waitRetry != nil {
		return c.waitRetry(ctx, delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func isRetryableClientTransportError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var requestError *url.Error
	if !errors.As(err, &requestError) || requestError.Err == nil {
		return false
	}
	if requestError.Timeout() {
		return true
	}
	var dnsError *net.DNSError
	var operationError *net.OpError
	var recordError *tls.RecordHeaderError
	var certificateError *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	return errors.As(requestError.Err, &dnsError) || errors.As(requestError.Err, &operationError) ||
		errors.As(requestError.Err, &recordError) || errors.As(requestError.Err, &certificateError) || errors.As(requestError.Err, &unknownAuthority)
}
