package isis

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
)

// varyingWriter merges the credential headers into Vary before the response header is sent, so a
// handler that sets Vary instead of adding to it cannot drop them. It implements only
// http.ResponseWriter; newVaryingWriter adds the optional interfaces the wrapped writer has.
type varyingWriter struct {
	http.ResponseWriter
	sent bool
}

// The capability types add one optional interface each. They embed the varyingWriter so a composite
// of them keeps one WriteHeader and Write, and each is used only when the wrapped writer has the
// interface it forwards to.
type (
	flushes     struct{ *varyingWriter }
	hijacks     struct{ *varyingWriter }
	pushes      struct{ *varyingWriter }
	readsFromer struct{ *varyingWriter }
)

// Flush sends the header (merging Vary first) and any buffered data.
func (writer flushes) Flush() {
	writer.commitVary()
	writer.ResponseWriter.(http.Flusher).Flush()
}

// Hijack hands over the connection; Vary no longer matters once it is taken.
func (writer hijacks) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return writer.ResponseWriter.(http.Hijacker).Hijack()
}

// Push starts an HTTP/2 server push.
func (writer pushes) Push(target string, options *http.PushOptions) error {
	return writer.ResponseWriter.(http.Pusher).Push(target, options)
}

// ReadFrom copies from reader, keeping the underlying writer's fast path.
func (writer readsFromer) ReadFrom(reader io.Reader) (int64, error) {
	writer.commitVary()
	return writer.ResponseWriter.(io.ReaderFrom).ReadFrom(reader)
}

// Each composite is the varyingWriter plus the capabilities its name lists.
type (
	flushHijack struct {
		*varyingWriter
		flushes
		hijacks
	}
	flushPush struct {
		*varyingWriter
		flushes
		pushes
	}
	flushRead struct {
		*varyingWriter
		flushes
		readsFromer
	}
	hijackPush struct {
		*varyingWriter
		hijacks
		pushes
	}
	hijackRead struct {
		*varyingWriter
		hijacks
		readsFromer
	}
	pushRead struct {
		*varyingWriter
		pushes
		readsFromer
	}
	flushHijackPush struct {
		*varyingWriter
		flushes
		hijacks
		pushes
	}
	flushHijackRead struct {
		*varyingWriter
		flushes
		hijacks
		readsFromer
	}
	flushPushRead struct {
		*varyingWriter
		flushes
		pushes
		readsFromer
	}
	hijackPushRead struct {
		*varyingWriter
		hijacks
		pushes
		readsFromer
	}
	flushHijackPushRead struct {
		*varyingWriter
		flushes
		hijacks
		pushes
		readsFromer
	}
)

// newVaryingWriter wraps response so that Vary is merged before the header is sent. The result
// implements http.Flusher, http.Hijacker, http.Pusher and io.ReaderFrom exactly when response does,
// and Unwrap lets http.ResponseController reach response. It also returns the varyingWriter so the
// caller can merge for a handler that never writes.
func newVaryingWriter(response http.ResponseWriter) (http.ResponseWriter, *varyingWriter) {
	core := &varyingWriter{ResponseWriter: response}
	_, flush := response.(http.Flusher)
	_, hijack := response.(http.Hijacker)
	_, push := response.(http.Pusher)
	_, read := response.(io.ReaderFrom)
	f, h, p, r := flushes{core}, hijacks{core}, pushes{core}, readsFromer{core}
	switch {
	case flush && hijack && push && read:
		return flushHijackPushRead{core, f, h, p, r}, core
	case hijack && push && read:
		return hijackPushRead{core, h, p, r}, core
	case flush && push && read:
		return flushPushRead{core, f, p, r}, core
	case flush && hijack && read:
		return flushHijackRead{core, f, h, r}, core
	case flush && hijack && push:
		return flushHijackPush{core, f, h, p}, core
	case push && read:
		return pushRead{core, p, r}, core
	case hijack && read:
		return hijackRead{core, h, r}, core
	case hijack && push:
		return hijackPush{core, h, p}, core
	case flush && read:
		return flushRead{core, f, r}, core
	case flush && push:
		return flushPush{core, f, p}, core
	case flush && hijack:
		return flushHijack{core, f, h}, core
	case read:
		return struct {
			*varyingWriter
			readsFromer
		}{core, r}, core
	case push:
		return struct {
			*varyingWriter
			pushes
		}{core, p}, core
	case hijack:
		return struct {
			*varyingWriter
			hijacks
		}{core, h}, core
	case flush:
		return struct {
			*varyingWriter
			flushes
		}{core, f}, core
	}
	return core, core
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (writer *varyingWriter) Unwrap() http.ResponseWriter { return writer.ResponseWriter }

// WriteHeader merges Vary and sends the status. An informational status (1xx other than 101) is
// followed by the final one, so Vary is merged again for that.
func (writer *varyingWriter) WriteHeader(status int) {
	if informational(status) {
		writer.mergeVary()
	} else {
		writer.commitVary()
	}
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *varyingWriter) Write(body []byte) (int, error) {
	writer.commitVary()
	return writer.ResponseWriter.Write(body)
}

func informational(status int) bool {
	return status >= http.StatusContinue && status < http.StatusOK && status != http.StatusSwitchingProtocols
}

// commitVary merges Vary for the header that is about to be sent for good.
func (writer *varyingWriter) commitVary() {
	writer.mergeVary()
	writer.sent = true
}

// mergeVary adds the credential names to Vary, keeping what the handler listed. It does nothing
// once the final header is sent.
func (writer *varyingWriter) mergeVary() {
	if writer.sent {
		return
	}
	header := writer.Header()
	tokens := splitVary(header.Values("Vary"))
	if slices.Contains(tokens, "*") {
		return
	}
	for _, name := range varyOnCredentials {
		if !slices.ContainsFunc(tokens, func(token string) bool { return strings.EqualFold(token, name) }) {
			tokens = append(tokens, name)
		}
	}
	header.Set("Vary", strings.Join(tokens, ", "))
}
