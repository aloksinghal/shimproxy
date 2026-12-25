package remote

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/aloksinghal/shimproxy/pkg/transport"
)

// readBoundedBody reads up to maxSize bytes from r and returns ErrPayloadTooLarge
// if r contains more than maxSize bytes.
func readBoundedBody(r io.Reader, maxSize int64) ([]byte, error) {
	if maxSize <= 0 {
		maxSize = transport.DefaultMaxMessageSize
	}
	limited := io.LimitReader(r, maxSize+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, transport.ErrPayloadTooLarge
	}
	return data, nil
}

type sseEvent struct {
	event string
	id    string
	retry string
	data  []byte
}

// forEachSSEEvent parses an SSE stream with per-event size bounding and strict
// UTF-8 validation, invoking fn for each event that carries a non-empty data payload.
func forEachSSEEvent(r io.Reader, maxSize int64, fn func(ev sseEvent) error) error {
	if maxSize <= 0 {
		maxSize = transport.DefaultMaxMessageSize
	}
	reader := bufio.NewReaderSize(r, 16*1024)

	var (
		cur      sseEvent
		dataBuf  bytes.Buffer
		lineBuf  bytes.Buffer
		evBytes  int64
		hasData  bool
	)

	flush := func() error {
		if hasData && dataBuf.Len() > 0 {
			payload := bytes.TrimSpace(dataBuf.Bytes())
			if len(payload) > 0 {
				if !utf8.Valid(payload) {
					return transport.ErrInvalidUTF8
				}
				ev := sseEvent{
					event: cur.event,
					id:    cur.id,
					retry: cur.retry,
					data:  make([]byte, len(payload)),
				}
				copy(ev.data, payload)
				if err := fn(ev); err != nil {
					return err
				}
			}
		}
		cur = sseEvent{}
		dataBuf.Reset()
		evBytes = 0
		hasData = false
		return nil
	}

	for {
		lineBuf.Reset()
		var readErr error
		for {
			chunk, isPrefix, err := reader.ReadLine()
			if err != nil {
				readErr = err
			}
			if int64(lineBuf.Len()+len(chunk)) > maxSize {
				return transport.ErrPayloadTooLarge
			}
			lineBuf.Write(chunk)
			if !isPrefix || err != nil {
				break
			}
		}

		if readErr != nil && readErr != io.EOF {
			return readErr
		}

		line := lineBuf.String()
		if line == "" {
			if err := flush(); err != nil {
				return err
			}
			if readErr == io.EOF {
				return nil
			}
			continue
		}

		if strings.HasPrefix(line, ":") {
			// SSE comment / keepalive
			if readErr == io.EOF {
				return flush()
			}
			continue
		}

		field, value, found := strings.Cut(line, ":")
		if !found {
			field = line
			value = ""
		} else {
			value = strings.TrimPrefix(value, " ")
		}

		evBytes += int64(len(value))
		if evBytes > maxSize {
			return transport.ErrPayloadTooLarge
		}

		switch field {
		case "data":
			if hasData {
				dataBuf.WriteByte('\n')
			}
			dataBuf.WriteString(value)
			hasData = true
		case "event":
			cur.event = value
		case "id":
			cur.id = value
		case "retry":
			cur.retry = value
		}

		if readErr == io.EOF {
			return flush()
		}
	}
}

func writeSSEEvent(w io.Writer, ev sseEvent) error {
	var buf bytes.Buffer
	if ev.event != "" {
		fmt.Fprintf(&buf, "event: %s\n", ev.event)
	}
	if ev.id != "" {
		fmt.Fprintf(&buf, "id: %s\n", ev.id)
	}
	if ev.retry != "" {
		fmt.Fprintf(&buf, "retry: %s\n", ev.retry)
	}
	for _, line := range bytes.Split(ev.data, []byte("\n")) {
		fmt.Fprintf(&buf, "data: %s\n", line)
	}
	buf.WriteByte('\n')
	_, err := w.Write(buf.Bytes())
	return err
}
