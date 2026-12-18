package transport

import "encoding/json"

// JSON-RPC 2.0 standard error codes.
type ErrorCode int

const (
	CodeParseError     ErrorCode = -32700
	CodeInvalidRequest ErrorCode = -32600
	CodeMethodNotFound ErrorCode = -32601
	CodeInvalidParams  ErrorCode = -32602
	CodeInternalError  ErrorCode = -32603
	CodeSecurityDenied ErrorCode = -32001
)

// ResponseError represents the error object in a JSON-RPC response.
type ResponseError struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
	Data    any       `json:"data,omitempty"`
}

func (e *ResponseError) Error() string {
	return e.Message
}

// Response represents a standard JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id"`
	Result  any            `json:"result,omitempty"`
	Error   *ResponseError `json:"error,omitempty"`
}

// NewErrorResponse builds a standard JSON-RPC error response.
func NewErrorResponse(id any, code ErrorCode, message string, data any) *Response {
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Error: &ResponseError{
			Code:    code,
			Message: message,
			Data:    data,
		},
	}
}

// NewParseErrorResponse builds a JSON-RPC -32700 Parse error response.
func NewParseErrorResponse(data any) *Response {
	return NewErrorResponse(nil, CodeParseError, "Parse error", data)
}

// Marshal serializes the response to a JSON byte slice.
func (r *Response) Marshal() ([]byte, error) {
	return json.Marshal(r)
}
