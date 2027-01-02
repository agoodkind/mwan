package networkjson

// Both dataplanes enter the JSON decoder here. After stripping JSONC
// comments and parsing the common document, the builder compiles Linux
// or OVS settings.
//
// Example:
//
//	{
//	  // OVS dataplane
//	  "goodkind-mwan-steering:mwan": {"dataplane": "ovs"}
//	}
//	Result: compiled OVS dataplane configuration

import "encoding/json"

// SyntaxError supports [errors.As] matching in [networkload.Load] for the
// "decode <path>: <err>" error format.
type SyntaxError struct {
	err error
}

// Error formats the wrapped JSON syntax error with a "decode: " prefix.
//
// networkload.Load inspects SyntaxError with [errors.As] so malformed JSON
// documents report decode failures alongside the source file path.
//
// Example:
//
//	A truncated /etc/mwan/network.json fails decoding and reports
//	"decode /etc/mwan/network.json: unexpected end of JSON input".
func (e *SyntaxError) Error() string {
	return "decode: " + e.err.Error()
}

// Unwrap returns the underlying JSON syntax error.
//
// networkload.Load calls Unwrap to report JSON syntax errors together with
// the path of the file that failed decoding.
//
// Example:
//
//	Errors.As matches *SyntaxError and unwraps the json.SyntaxError so
//	the log records the exact byte offset in /etc/mwan/network.json.
func (e *SyntaxError) Unwrap() error {
	return e.err
}

// Decode strips JSONC comments, parses network configuration JSON, and runs
// semantic checks.
//
// Decode treats JSON null as an absent member and records invalid provider
// entries in Config.Rejected. Call networkload.Load when the caller also
// needs libyang YANG schema validation.
//
// Example:
//
//	Unit tests pass a raw network.json byte slice to Decode and inspect
//	the compiled WAN entries and firewall rules.
func Decode(data []byte) (*Config, error) {
	standard, err := StripComments(data)
	if err != nil {
		return nil, &SyntaxError{err: err}
	}

	return DecodeStandard(standard)
}

// DecodeStandard decodes pre-stripped RFC 8259 JSON bytes.
//
// Multi-stage callers pass pre-stripped RFC 8259 bytes directly for one-pass
// semantic decoding.
//
//	Input JSON: {"goodkind-mwan-steering:mwan": {"dataplane": "ovs"}}
//	Result: compiled OVS dataplane configuration
func DecodeStandard(data []byte) (*Config, error) {
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, &SyntaxError{err: err}
	}

	return build(&doc)
}
