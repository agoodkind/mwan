package networkjson

// Both dataplanes enter the JSON decoder here. After parsing the common
// document, the builder compiles Linux or OVS settings.

import "encoding/json"

// SyntaxError supports [errors.As] matching in [networkload.Load] for the
// "decode <path>: <err>" error format.
type SyntaxError struct {
	err error
}

// Error formats the wrapped JSON syntax error with a "decode: " prefix.
//
// networkload.Load inspects SyntaxError with errors.As so malformed JSON
// documents report decode failures alongside the source file path.
//
// For example, a truncated /etc/mwan/network.json fails decoding and reports
// "decode /etc/mwan/network.json: unexpected end of JSON input".
func (e *SyntaxError) Error() string {
	return "decode: " + e.err.Error()
}

// Unwrap returns the JSON error for [networkload.Load] to format with the path.
func (e *SyntaxError) Unwrap() error {
	return e.err
}

// Decode checks network settings, treats JSON null as an absent member, and
// records rejected providers in Config.Rejected. Use networkload.Load to check
// a file against the YANG schema.
func Decode(data []byte) (*Config, error) {
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, &SyntaxError{err: err}
	}

	return build(&doc)
}
