package isis_test

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// bareWriter is a ResponseWriter with no optional capability: it cannot flush, hijack or push.
type bareWriter struct {
	header   http.Header
	status   int
	sentVary []string
}

func (writer *bareWriter) Header() http.Header            { return writer.header }
func (writer *bareWriter) Write(body []byte) (int, error) { return len(body), nil }
func (writer *bareWriter) WriteHeader(status int) {
	writer.status = status
	writer.sentVary = slices.Clone(writer.header.Values("Vary"))
}

// hijackingWriter is a bareWriter that can also hand over its connection.
type hijackingWriter struct {
	bareWriter
	hijacked bool
}

func (writer *hijackingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	writer.hijacked = true
	return nil, nil, nil
}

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
	}))
	handler.ServeHTTP(underlying, gateRequest(""))
	if !underlying.hijacked {
		t.Fatal("the underlying writer was not hijacked")
	}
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

func TestOptionalMiddlewareStillMergesVaryAfterAFlushTheServerCannotDo(t *testing.T) {
	w := newWorld(t)
	underlying := &bareWriter{header: http.Header{}}
	handler := gateOf(t, w.issuer, origin).OptionalMiddleware(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		_ = http.NewResponseController(response).Flush()
		response.Header().Set("Vary", "Accept-Language")
		response.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(underlying, gateRequest(""))
	if got := strings.Join(underlying.sentVary, "|"); got != "Accept-Language, Cookie, Authorization" {
		t.Fatalf("sent Vary %q after a failed flush, want Accept-Language, Cookie, Authorization", got)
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
	if got := strings.Join(recorder.Result().Header.Values("Vary"), "|"); got != "Accept-Language, Cookie, Authorization" || !recorder.Flushed {
		t.Fatalf("Vary %q flushed %v, want the merged Vary and a flush", got, recorder.Flushed)
	}
}

func TestOptionalMiddlewareMergesVaryAgainAfterAnInformationalStatus(t *testing.T) {
	w := newWorld(t)
	handler := gateOf(t, w.issuer, origin).OptionalMiddleware(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Link", "</a.css>; rel=preload")
		response.WriteHeader(http.StatusEarlyHints)
		response.Header().Set("Vary", "Accept-Language")
		response.WriteHeader(http.StatusOK)
	}))
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	reply, err := http.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Body.Close()
	if got := strings.Join(reply.Header.Values("Vary"), "|"); got != "Accept-Language, Cookie, Authorization" {
		t.Fatalf("final Vary %q, want Accept-Language, Cookie, Authorization", got)
	}
}

// unwrapOnly is an outer middleware's writer that exposes only Unwrap, as in the Go 1.20 idiom.
type unwrapOnly struct{ inner http.ResponseWriter }

func (writer unwrapOnly) Header() http.Header            { return writer.inner.Header() }
func (writer unwrapOnly) Write(body []byte) (int, error) { return writer.inner.Write(body) }
func (writer unwrapOnly) WriteHeader(status int)         { writer.inner.WriteHeader(status) }
func (writer unwrapOnly) Unwrap() http.ResponseWriter    { return writer.inner }

func TestOptionalMiddlewareMergesVaryBeforeAFlushThroughAnUnwrapOnlyWriter(t *testing.T) {
	w := newWorld(t)
	recorder := httptest.NewRecorder()
	handler := gateOf(t, w.issuer, origin).OptionalMiddleware(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Vary", "Accept-Language")
		if err := http.NewResponseController(response).Flush(); err != nil {
			t.Errorf("Flush: %v", err)
		}
	}))
	handler.ServeHTTP(unwrapOnly{recorder}, gateRequest(""))
	if got := strings.Join(recorder.Result().Header.Values("Vary"), "|"); got != "Accept-Language, Cookie, Authorization" {
		t.Fatalf("sent Vary %q, want Accept-Language, Cookie, Authorization", got)
	}
}
