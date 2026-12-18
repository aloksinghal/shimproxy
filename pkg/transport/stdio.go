package transport

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"unicode/utf8"
)

const (
	// DefaultMaxMessageSize bounds single JSON-RPC messages (e.g., 4MB).
	DefaultMaxMessageSize int64 = 4 * 1024 * 1024

	// InitialBufferSize is the default starting capacity for the reader buffer (64KB).
	InitialBufferSize = 64 * 1024
)

var (
	ErrPayloadTooLarge = errors.New("mcp-shield: payload exceeds maximum allowed size")
	ErrInvalidUTF8     = errors.New("mcp-shield: invalid utf-8 payload")
)

type StdioTransport struct {
	reader  *bufio.Reader
	rawR    io.Reader
	writer  io.Writer
	maxSize int64

	readMu  sync.Mutex
	writeMu sync.Mutex
}

func NewStdioTransport(r io.Reader, w io.Writer, maxSize int64) *StdioTransport {
	if maxSize <= 0 {
		maxSize = DefaultMaxMessageSize
	}

	bufSize := InitialBufferSize
	if int(maxSize) < bufSize {
		bufSize = int(maxSize)
	}
	if bufSize < 4096 {
		bufSize = 4096
	}

	return &StdioTransport{
		reader:  bufio.NewReaderSize(r, bufSize),
		rawR:    r,
		writer:  w,
		maxSize: maxSize,
	}
}

// ReadMessage pulls the next valid JSON-RPC frame from the ingress stream.
func (t *StdioTransport) ReadMessage(ctx context.Context) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	t.readMu.Lock()
	defer t.readMu.Unlock()

	for {
		var buf bytes.Buffer
		tooLarge := false

		for {
			chunk, isPrefix, err := t.reader.ReadLine()
			if err != nil {
				if errors.Is(err, io.EOF) && buf.Len() == 0 && len(chunk) == 0 {
					return nil, io.EOF
				}
				if !errors.Is(err, io.EOF) {
					return nil, err
				}
			}

			if !tooLarge {
				if int64(buf.Len()+len(chunk)) > t.maxSize {
					tooLarge = true
					buf.Reset()
				} else {
					buf.Write(chunk)
				}
			}

			if !isPrefix || errors.Is(err, io.EOF) {
				break
			}
		}

		if tooLarge {
			return nil, ErrPayloadTooLarge
		}

		trimmed := bytes.TrimSpace(buf.Bytes())
		if len(trimmed) == 0 {
			// Skip blank/empty delimiter lines
			continue
		}

		// 1. Enforce strict UTF-8 validation
		if !utf8.Valid(trimmed) {
			return nil, ErrInvalidUTF8
		}

		// 2. Return a safe, independent copy of the trimmed message frame
		msg := make([]byte, len(trimmed))
		copy(msg, trimmed)
		return msg, nil
	}
}

// WriteMessage sends a JSON-RPC message frame to the egress stream.
// It enforces thread safety via mutex and upper-bounds the payload size.
func (t *StdioTransport) WriteMessage(ctx context.Context, data []byte) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	if int64(len(data)) > t.maxSize {
		return ErrPayloadTooLarge
	}

	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	// Ensure newline frame termination
	var payload []byte
	if len(data) == 0 || data[len(data)-1] != '\n' {
		payload = make([]byte, len(data)+1)
		copy(payload, data)
		payload[len(data)] = '\n'
	} else {
		payload = data
	}

	_, err := t.writer.Write(payload)
	return err
}

// Close closes the underlying reader and writer if they implement io.Closer.
func (t *StdioTransport) Close() error {
	var errs []error
	if closer, ok := t.rawR.(io.Closer); ok {
		if err := closer.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if closer, ok := t.writer.(io.Closer); ok && any(t.writer) != any(t.rawR) {
		if err := closer.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
