package isis_test

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// bareWriter is a ResponseWriter with no optional capability: it cannot flush, hijack or push.
type bareWriter struct {
	header http.Header
	status int
}

func (writer *bareWriter) Header() http.Header            { return writer.header }
func (writer *bareWriter) Write(body []byte) (int, error) { return len(body), nil }
func (writer *bareWriter) WriteHeader(status int)         { writer.status = status }

// hijackingWriter is a bareWriter that can also hand over its connection.
type hijackingWriter struct {
	bareWriter
	hijacked bool
}

func (writer *hijackingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	writer.hijacked = true
	return nil, nil, nil
}

// pushingWriter is a bareWriter that can also push.
type pushingWriter struct{ bareWriter }

func (writer *pushingWriter) Push(string, *http.PushOptions) error { return nil }

func TestOptionalMiddlewareLetsAnAnonymousRequestHijackTheConnection(t *testing.T) {
	w := newWorld(t)
	underlying := &hijackingWriter{bareWriter: bareWriter{header: http.Header{}}}
	handler := gateOf(t, w.issuer, origin).OptionalMiddleware(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		hijacker, ok := response.(http.Hijacker)
		if !ok {
			t.Error("the writer does not implement http.Hijacker, want it forwarded")
			return
		}
		if _, _, err := hijacker.Hijack(); err != nil {
			t.Errorf("Hijack: %v", err)
		}
		if _, ok := response.(http.Pusher); ok {
			t.Error("the writer implements http.Pusher though the server's does not")
		}
	}))
	handler.ServeHTTP(underlying, gateRequest(""))
	if !underlying.hijacked {
		t.Fatal("the underlying writer was not hijacked")
	}
}

func TestOptionalMiddlewareForwardsPushOnlyWhenTheServerCan(t *testing.T) {
	w := newWorld(t)
	underlying := &pushingWriter{bareWriter{header: http.Header{}}}
	handler := gateOf(t, w.issuer, origin).OptionalMiddleware(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		if _, ok := response.(http.Pusher); !ok {
			t.Error("the writer does not implement http.Pusher, want it forwarded")
		}
	}))
	handler.ServeHTTP(underlying, gateRequest(""))
}

func TestOptionalMiddlewareDoesNotClaimToFlushWhenTheServerCannot(t *testing.T) {
	w := newWorld(t)
	underlying := &bareWriter{header: http.Header{}}
	var got error
	handler := gateOf(t, w.issuer, origin).OptionalMiddleware(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		got = http.NewResponseController(response).Flush()
	}))
	handler.ServeHTTP(underlying, gateRequest(""))
	if !errors.Is(got, http.ErrNotSupported) {
		t.Fatalf("ResponseController.Flush = %v, want ErrNotSupported", got)
	}
}

func TestOptionalMiddlewareFlushesAndStillMergesVary(t *testing.T) {
	w := newWorld(t)
	recorder := httptest.NewRecorder()
	handler := gateOf(t, w.issuer, origin).OptionalMiddleware(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Vary", "Accept-Language")
		if err := http.NewResponseController(response).Flush(); err != nil {
			t.Errorf("Flush: %v", err)
		}
	}))
	handler.ServeHTTP(recorder, gateRequest(""))
	if got := strings.Join(recorder.Header().Values("Vary"), "|"); got != "Accept-Language, Cookie, Authorization" || !recorder.Flushed {
		t.Fatalf("Vary %q flushed %v, want the merged Vary and a flush", got, recorder.Flushed)
	}
}

func TestOptionalMiddlewareMergesVaryAgainAfterAnInformationalStatus(t *testing.T) {
	w := newWorld(t)
	recorder := httptest.NewRecorder()
	handler := gateOf(t, w.issuer, origin).OptionalMiddleware(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Link", "</a.css>; rel=preload")
		response.WriteHeader(http.StatusEarlyHints)
		response.Header().Set("Vary", "Accept-Language")
		response.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(recorder, gateRequest(""))
	if got := strings.Join(recorder.Header().Values("Vary"), "|"); got != "Accept-Language, Cookie, Authorization" {
		t.Fatalf("final Vary %q, want Accept-Language, Cookie, Authorization", got)
	}
}
