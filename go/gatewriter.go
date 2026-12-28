package isis

import (
	"bufio"
	"net"
	"net/http"
	"slices"
	"strings"
)

// varyingWriter merges the credential headers into Vary before the response header is sent, so a
// handler that sets Vary instead of adding to it cannot drop them. It always implements
// http.Flusher (with FlushError) and http.Hijacker, and each delegates through an
// http.ResponseController, so a writer further down that cannot flush or hijack answers
// http.ErrNotSupported. It does not forward http.Pusher or io.ReaderFrom.
type varyingWriter struct {
	http.ResponseWriter
	sent bool
}

// newVaryingWriter wraps response so that Vary is merged before the header is sent.
func newVaryingWriter(response http.ResponseWriter) *varyingWriter {
	return &varyingWriter{ResponseWriter: response}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (writer *varyingWriter) Unwrap() http.ResponseWriter { return writer.ResponseWriter }

// FlushError merges Vary, then flushes through the underlying writer chain. It returns the inner
// flush error: http.ErrNotSupported when nothing in the chain can flush, in which case nothing was
// sent and a later change to Vary is still merged, or a write error from the connection, after
// which the response is lost anyway. http.ResponseController calls it.
func (writer *varyingWriter) FlushError() error {
	writer.mergeVary()
	err := http.NewResponseController(writer.ResponseWriter).Flush()
	if err == nil {
		writer.sent = true
	}
	return err
}

// Flush implements http.Flusher, which has no error result; a failed flush is reported only
// through FlushError.
func (writer *varyingWriter) Flush() {
	_ = writer.FlushError()
}

// Hijack hands over the connection, or returns http.ErrNotSupported when the underlying chain
// cannot. Vary no longer matters once the connection is taken.
func (writer *varyingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(writer.ResponseWriter).Hijack()
}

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
