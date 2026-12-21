package networkjson_test

// Comment handling tests check single-line comments, block comments, string
// preservation, byte-offset stability, trailing comma rejection, and baseline
// firewall decoding.
//
// Example:
//
//	// header
//	{"url": "https://example.test/ip"}
//	Result: {"url":"https://example.test/ip"}

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/networkjson"
)

func TestStripCommentsPreservesStringsAndOffsets(t *testing.T) {
	input := "// top-of-file header\n" +
		"{\n" +
		"  /* block comment\n" +
		"     spanning two lines */\n" +
		"  \"url\": \"https://example.test/ip\", // inline comment\n" +
		"  \"note\": \"/* not a comment */\",\n" +
		"  \"escaped\": \"quote \\\" // still inside string\",\n" +
		"  \"vlan\": 4296 /* 4096 + 200 */\n" +
		"} // trailing EOF comment without newline"

	standard, err := networkjson.StripComments([]byte(input))
	if err != nil {
		t.Fatalf("StripComments failed: %v", err)
	}

	if len(standard) != len(input) {
		t.Fatalf("StripComments changed byte length: got %d, want %d", len(standard), len(input))
	}

	gotLines := bytes.Count(standard, []byte("\n"))
	wantLines := strings.Count(input, "\n")
	if gotLines != wantLines {
		t.Fatalf("StripComments changed newline count: got %d, want %d", gotLines, wantLines)
	}

	for _, marker := range []string{
		`"https://example.test/ip"`,
		`"/* not a comment */"`,
		`"quote \" // still inside string"`,
		`4296`,
	} {
		wantOffset := strings.Index(input, marker)
		gotOffset := bytes.Index(standard, []byte(marker))
		if gotOffset != wantOffset {
			t.Fatalf("marker %s moved from byte offset %d to %d", marker, wantOffset, gotOffset)
		}
	}

	canonical, err := networkjson.Canonicalize([]byte(input))
	if err != nil {
		t.Fatalf("Canonicalize failed: %v", err)
	}

	want := `{"escaped":"quote \" // still inside string",` +
		`"note":"/* not a comment */",` +
		`"url":"https://example.test/ip","vlan":4296}`
	if string(canonical) != want {
		t.Fatalf("Canonicalize = %s, want %s", canonical, want)
	}
}

func TestCanonicalizeJSONCCommentEdgeCases(t *testing.T) {
	t.Run(
		"lone surrogate text inside comments ignored",
		func(t *testing.T) {
			input := "// \\uD800 inside line comment\n" +
				"/* \\uDC00 inside block comment */\n" +
				`{"ok": true}`
			requireCanonical(t, input, `{"ok":true}`)
		},
	)

	t.Run(
		"lone surrogate offset preserved after multiline comments",
		func(t *testing.T) {
			const surrogateOffsetInBody = 22

			prefix := "// header comment\n/* block line 1\n   block line 2 */\n"
			high := jsonEscape(0xd83d)
			low := jsonEscape(0xde00)
			body := `["ok","` + high + low + `","` + high + ` "]`
			input := prefix + body
			wantOffset := len(prefix) + surrogateOffsetInBody
			want := "canonicalize: lone UTF-16 surrogate escape at byte offset " +
				strconv.Itoa(wantOffset)
			requireCanonicalizeError(t, input, want)
		},
	)

	t.Run(
		"syntax error after multiline comments keeps json error and offset",
		func(t *testing.T) {
			prefix := "// header comment\n/* line 1\nline 2 */\n"
			input := prefix + `{"a": }`
			_, err := networkjson.Canonicalize([]byte(input))
			if err == nil || !strings.Contains(err.Error(), "missing value after object key") {
				t.Fatalf("Canonicalize error = %v, want missing value after object key", err)
			}

			var syntaxErr *json.SyntaxError
			if !errors.As(err, &syntaxErr) {
				t.Fatalf("Canonicalize error = %T (%v), want wrapped *json.SyntaxError", err, err)
			}

			wantOffset := int64(len(prefix) + len(`{"a": }`))
			if syntaxErr.Offset != wantOffset {
				t.Fatalf("SyntaxError.Offset = %d, want %d", syntaxErr.Offset, wantOffset)
			}
		},
	)

	t.Run(
		"trailing commas rejected even beside comments",
		func(t *testing.T) {
			for _, testCase := range []struct {
				name  string
				input string
				want  string
			}{
				{
					name:  "array trailing comma with comment",
					input: "/* list */\n[1, // trailing comma\n]",
					want:  "canonicalize: invalid character ',' looking for beginning of value",
				},
				{
					name:  "object trailing comma with comment",
					input: "{\"a\": 1, /* trailing */\n}",
					want:  "canonicalize: invalid character ',' looking for beginning of value",
				},
			} {
				t.Run(
					testCase.name,
					func(t *testing.T) {
						requireCanonicalizeError(t, testCase.input, testCase.want)
					},
				)
			}
		},
	)

	t.Run(
		"unclosed block comment and line separator rejected",
		func(t *testing.T) {
			for _, testCase := range []struct {
				name  string
				input string
				want  string
			}{
				{
					name:  "unclosed block comment at top",
					input: "/* unclosed comment\n{\"a\": 1}",
					want:  "canonicalize: unclosed block comment",
				},
				{
					name:  "unclosed block comment after value",
					input: "{\"a\": 1} /* unclosed",
					want:  "canonicalize: unclosed block comment",
				},
				{
					name:  "unicode line separator inside line comment",
					input: "// bad\u2028comment\n{\"a\": 1}",
					want:  "canonicalize: line separator inside line comment",
				},
				{
					name:  "invalid UTF-8 inside comment",
					input: "// \xff\n{\"a\": 1}",
					want:  "canonicalize: document is not valid UTF-8",
				},
			} {
				t.Run(
					testCase.name,
					func(t *testing.T) {
						requireCanonicalizeError(t, testCase.input, testCase.want)

						_, decodeErr := networkjson.Decode([]byte(testCase.input))
						var syntax *networkjson.SyntaxError
						if !errors.As(decodeErr, &syntax) {
							t.Fatalf(
								"Decode(%q) error = %v, want *networkjson.SyntaxError",
								testCase.input,
								decodeErr,
							)
						}
					},
				)
			}
		},
	)
}

func TestLoadBaselineAcceptsJSONCComments(t *testing.T) {
	plain := `{
  "ietf-interfaces:interfaces": {
    "goodkind-mwan-steering:steering-group": {
      "routes": {
        "internal-interface": ["enmwanbr0"]
      },
      "firewall": {
        "management-interface": "oob_net0",
        "management-service": [
          { "protocol": "tcp", "port": 22 }
        ]
      }
    },
    "interface": [
      { "name": "oob_net0", "type": "iana-if-type:other" },
      { "name": "enmwanbr0", "type": "iana-if-type:other" }
    ]
  }
}`
	commented := "// Firewall baseline with JSONC comments\n" +
		"{\n" +
		"  /* interfaces root */\n" +
		"  \"ietf-interfaces:interfaces\": {\n" +
		"    \"goodkind-mwan-steering:steering-group\": {\n" +
		"      \"routes\": {\n" +
		"        \"internal-interface\": [\"enmwanbr0\"] // downstream router port\n" +
		"      },\n" +
		"      \"firewall\": {\n" +
		"        \"management-interface\": \"oob_net0\", // management port\n" +
		"        \"management-service\": [\n" +
		"          { \"protocol\": \"tcp\", \"port\": 22 } /* SSH */\n" +
		"        ]\n" +
		"      }\n" +
		"    },\n" +
		"    \"interface\": [\n" +
		"      { \"name\": \"oob_net0\", \"type\": \"iana-if-type:other\" },\n" +
		"      { \"name\": \"enmwanbr0\", \"type\": \"iana-if-type:other\" }\n" +
		"    ]\n" +
		"  }\n" +
		"} // end of baseline"

	dir := t.TempDir()
	plainPath := filepath.Join(dir, "plain.json")
	commentedPath := filepath.Join(dir, "commented.jsonc")
	if err := os.WriteFile(plainPath, []byte(plain), 0o600); err != nil {
		t.Fatalf("write plain baseline: %v", err)
	}

	if err := os.WriteFile(commentedPath, []byte(commented), 0o600); err != nil {
		t.Fatalf("write commented baseline: %v", err)
	}

	want, err := networkjson.LoadBaseline(plainPath)
	if err != nil {
		t.Fatalf("LoadBaseline plain: %v", err)
	}

	got, err := networkjson.LoadBaseline(commentedPath)
	if err != nil {
		t.Fatalf("LoadBaseline commented: %v", err)
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadBaseline commented differs:\ngot  %+v\nwant %+v", got, want)
	}

	brokenPath := filepath.Join(dir, "broken.jsonc")
	if err := os.WriteFile(brokenPath, []byte("/* unclosed\n"+plain), 0o600); err != nil {
		t.Fatalf("write broken baseline: %v", err)
	}

	if _, err := networkjson.LoadBaseline(brokenPath); err == nil ||
		!strings.Contains(err.Error(), "unclosed block comment") {
		t.Fatalf("LoadBaseline broken error = %v, want unclosed block comment", err)
	}
}
