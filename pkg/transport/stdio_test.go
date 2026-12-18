package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestStdioTransport_ValidMessages(t *testing.T) {
	ctx := context.Background()

	input := `{"jsonrpc":"2.0","method":"ping","id":1}` + "\n\n" + `{"jsonrpc":"2.0","method":"pong","id":2}` + "\n"
	r := strings.NewReader(input)
	var w bytes.Buffer

	transport := NewStdioTransport(r, &w, 1024)

	// Read first message
	msg1, err := transport.ReadMessage(ctx)
	if err != nil {
		t.Fatalf("unexpected error reading msg1: %v", err)
	}
	expected1 := `{"jsonrpc":"2.0","method":"ping","id":1}`
	if string(msg1) != expected1 {
		t.Errorf("got %q, expected %q", string(msg1), expected1)
	}

	// Read second message (verifying blank lines were skipped)
	msg2, err := transport.ReadMessage(ctx)
	if err != nil {
		t.Fatalf("unexpected error reading msg2: %v", err)
	}
	expected2 := `{"jsonrpc":"2.0","method":"pong","id":2}`
	if string(msg2) != expected2 {
		t.Errorf("got %q, expected %q", string(msg2), expected2)
	}

	// Next read should be EOF
	_, err = transport.ReadMessage(ctx)
	if !errors.Is(err, io.EOF) {
		t.Errorf("expected io.EOF, got %v", err)
	}
}

func TestStdioTransport_PayloadTooLarge(t *testing.T) {
	ctx := context.Background()

	// Max size of 64 bytes
	maxSize := int64(64)
	largeMessage := strings.Repeat("A", int(maxSize)+10) + "\n"
	validMessage := `{"jsonrpc":"2.0","method":"ping","id":1}` + "\n"
	r := strings.NewReader(largeMessage + validMessage)
	var w bytes.Buffer

	transport := NewStdioTransport(r, &w, maxSize)

	// First read should fail with ErrPayloadTooLarge
	_, err := transport.ReadMessage(ctx)
	if !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}

	// Stream recovers and reads the next valid message
	msg, err := transport.ReadMessage(ctx)
	if err != nil {
		t.Fatalf("expected successful recovery read, got: %v", err)
	}
	if string(msg) != `{"jsonrpc":"2.0","method":"ping","id":1}` {
		t.Errorf("got %q, expected valid message", string(msg))
	}
}

func TestStdioTransport_InvalidUTF8(t *testing.T) {
	ctx := context.Background()

	// Non-UTF-8 corrupted byte sequence followed by newline
	corrupted := append([]byte{0x80, 0xFF, 0xFE}, '\n')
	r := bytes.NewReader(corrupted)
	var w bytes.Buffer

	transport := NewStdioTransport(r, &w, 1024)

	_, err := transport.ReadMessage(ctx)
	if !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("expected ErrInvalidUTF8, got %v", err)
	}
}

func TestStdioTransport_ClientDisconnectionEOF(t *testing.T) {
	ctx := context.Background()

	// Empty stream represents immediate EOF on disconnect
	r := strings.NewReader("")
	var w bytes.Buffer

	transport := NewStdioTransport(r, &w, 1024)

	_, err := transport.ReadMessage(ctx)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF on client disconnect, got %v", err)
	}
}

func TestStdioTransport_WriteMessage(t *testing.T) {
	ctx := context.Background()

	var w bytes.Buffer
	transport := NewStdioTransport(strings.NewReader(""), &w, 100)

	// Write without trailing newline
	msg := []byte(`{"jsonrpc":"2.0","result":"ok"}`)
	err := transport.WriteMessage(ctx, msg)
	if err != nil {
		t.Fatalf("unexpected write error: %v", err)
	}

	expected := `{"jsonrpc":"2.0","result":"ok"}` + "\n"
	if w.String() != expected {
		t.Errorf("got %q, expected %q", w.String(), expected)
	}

	// Write exceeding maxSize
	oversized := []byte(strings.Repeat("X", 101))
	err = transport.WriteMessage(ctx, oversized)
	if !errors.Is(err, ErrPayloadTooLarge) {
		t.Errorf("expected ErrPayloadTooLarge on oversized write, got %v", err)
	}
}

func TestStdioTransport_ConcurrentWrites(t *testing.T) {
	ctx := context.Background()

	var w bytes.Buffer
	transport := NewStdioTransport(strings.NewReader(""), &w, 1024)

	var wg sync.WaitGroup
	concurrentWriters := 20

	for i := 0; i < concurrentWriters; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := []byte(`{"id":` + string(rune('0'+id)) + `}`)
			_ = transport.WriteMessage(ctx, payload)
		}(i)
	}

	wg.Wait()

	lines := strings.Split(strings.TrimSpace(w.String()), "\n")
	if len(lines) != concurrentWriters {
		t.Errorf("expected %d written lines, got %d", concurrentWriters, len(lines))
	}
}

func TestJSONRPC_ParseErrorResponse(t *testing.T) {
	resp := NewParseErrorResponse("Payload exceeds max size")
	bytes, err := resp.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal parse error: %v", err)
	}

	expectedSub := `"code":-32700`
	if !strings.Contains(string(bytes), expectedSub) {
		t.Errorf("expected serialized error to contain %s, got: %s", expectedSub, string(bytes))
	}
}
