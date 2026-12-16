package main

import (
	"strings"
	"testing"
)

func TestSanitizeErrTextRedactsBearerAndRepeatedSecrets(t *testing.T) {
	in := "request failed: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretPayload, authorization: basic dXNlcjpwYXNz; https://u1:p1@sub.example.com/path?token=tok1&password=pw1&token=tok2"
	got := sanitizeErrText(in)

	for _, leaked := range []string{"eyJhbGciOiJIUzI1NiJ9", "secretPayload", "dXNlcjpwYXNz", "u1:p1", "tok1", "pw1", "tok2"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("expected %q to be redacted, got: %s", leaked, got)
		}
	}
	if !strings.Contains(got, "Authorization: Bearer ***") {
		t.Fatalf("expected Bearer token to be replaced with ***, got: %s", got)
	}
	if !strings.Contains(got, "https://***@sub.example.com/path?token=***&password=***&token=***") {
		t.Fatalf("expected URL userinfo and repeated query params redacted, got: %s", got)
	}
}
