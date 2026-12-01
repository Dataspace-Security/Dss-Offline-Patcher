package agent

import (
	"strings"
	"testing"
)

func TestSetupCode(t *testing.T) {
	fp := strings.Repeat("AB", 32)
	tok := "enr_" + strings.Repeat("0f", 32)
	in := SetupCode{ServerURL: "https://10.0.0.5:8443", CASHA256: fp, Token: tok}
	code := EncodeSetupCode(in)
	// Pasted with quotes, spaces and a line break in the middle.
	pasted := "  \"" + code[:40] + "\r\n" + code[40:] + "\"  "
	got, err := ParseSetupCode(pasted)
	if err != nil || got != in {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	for name, c := range map[string]string{
		"not a code":      "hello",
		"damaged":         "DSS1-@@@",
		"no fingerprint":  EncodeSetupCode(SetupCode{ServerURL: "https://10.0.0.5:8443", Token: tok}),
		"bad token":       EncodeSetupCode(SetupCode{ServerURL: "https://10.0.0.5:8443", CASHA256: fp, Token: "x; rm"}),
		"bad url":         EncodeSetupCode(SetupCode{ServerURL: "https://evil/path?x", CASHA256: fp, Token: tok}),
		"http with a pin": EncodeSetupCode(SetupCode{ServerURL: "http://10.0.0.5:8080", CASHA256: fp, Token: tok}),
		"plain http":      EncodeSetupCode(SetupCode{ServerURL: "http://192.168.1.4:8080", Token: tok}),
	} {
		if _, err := ParseSetupCode(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
