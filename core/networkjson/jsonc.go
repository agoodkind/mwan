package networkjson

// Network documents accept standard JSON alongside single-line and block
// comments. Comment stripping replaces comment bytes with ASCII spaces while
// keeping line breaks and byte offsets intact for schema and syntax errors.
//
// Example:
//
//	Before: {"mtu": /* uplink */ 1500}
//	Result: {"mtu":              1500}

import (
	"bytes"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/tailscale/hujson"
)

const (
	blockCommentOpen  = "/*"
	blockCommentClose = "*/"
)

var (
	errJSONCInvalidUTF8       = errors.New("document is not valid UTF-8")
	errUnclosedBlockComment   = errors.New("unclosed block comment")
	errLineSeparatorInComment = errors.New("line separator inside line comment")
)

// StripComments replaces // and /* */ comments outside JSON strings with
// ASCII spaces while keeping carriage returns, line feeds, and commas.
//
// Byte offsets and line numbers remain identical for downstream parsers.
// Invalid UTF-8, unclosed block comments, and Unicode line or paragraph
// separators inside line comments return an error.
//
//	Before: {"mtu": /* primary */ 1500}
//	Result: {"mtu":               1500}
func StripComments(data []byte) ([]byte, error) {
	if !utf8.Valid(data) {
		return nil, errJSONCInvalidUTF8
	}

	buf := slices.Clone(data)
	parsed, err := hujson.Parse(buf)
	if err == nil {
		blankParsedComments(&parsed)

		return buf, nil
	}

	if err := blankCommentsInMalformed(buf); err != nil {
		return nil, err
	}

	return buf, nil
}

func blankParsedComments(root *hujson.Value) {
	for node := range root.All() {
		blankExtraBytes(node.BeforeExtra)
		blankExtraBytes(node.AfterExtra)
		switch composite := node.Value.(type) {
		case *hujson.Object:
			blankExtraBytes(composite.AfterExtra)
		case *hujson.Array:
			blankExtraBytes(composite.AfterExtra)
		}
	}
}

func blankExtraBytes(extra hujson.Extra) {
	for offset, ch := range extra {
		if ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n' {
			extra[offset] = ' '
		}
	}
}

func blankCommentsInMalformed(buf []byte) error {
	for offset := 0; offset < len(buf); {
		switch buf[offset] {
		case '"':
			offset = skipJSONString(buf, offset)
		case '/':
			next, err := blankCommentAt(buf, offset)
			if err != nil {
				return err
			}

			offset = next
		default:
			offset++
		}
	}

	return nil
}

func skipJSONString(buf []byte, start int) int {
	for offset := start + 1; offset < len(buf); offset++ {
		if buf[offset] == '\\' {
			offset++

			continue
		}

		if buf[offset] == '"' {
			return offset + 1
		}
	}

	return len(buf)
}

func blankCommentAt(buf []byte, start int) (int, error) {
	if start+1 >= len(buf) {
		return start + 1, nil
	}

	if buf[start+1] == '/' {
		return blankLineComment(buf, start)
	}

	if buf[start+1] == '*' {
		return blankBlockComment(buf, start)
	}

	return start + 1, nil
}

func blankLineComment(buf []byte, start int) (int, error) {
	end := len(buf)
	if nl := bytes.IndexByte(buf[start:], '\n'); nl >= 0 {
		end = start + nl
	}

	segment := buf[start:end]
	if bytes.ContainsRune(segment, '\u2028') || bytes.ContainsRune(segment, '\u2029') {
		return 0, errLineSeparatorInComment
	}

	for offset := start; offset < end; offset++ {
		if buf[offset] != '\r' {
			buf[offset] = ' '
		}
	}

	return end, nil
}

func blankBlockComment(buf []byte, start int) (int, error) {
	bodyStart := start + len(blockCommentOpen)
	closeOffset := bytes.Index(buf[bodyStart:], []byte(blockCommentClose))
	if closeOffset < 0 {
		return 0, errUnclosedBlockComment
	}

	end := bodyStart + closeOffset + len(blockCommentClose)
	for offset := start; offset < end; offset++ {
		if buf[offset] != '\r' && buf[offset] != '\n' {
			buf[offset] = ' '
		}
	}

	return end, nil
}
