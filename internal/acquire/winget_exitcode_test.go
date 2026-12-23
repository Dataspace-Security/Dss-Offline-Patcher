package acquire

import "testing"

func TestParseExitCodeBounds(t *testing.T) {
	for s, want := range map[string]int{"0": 0, "3010": 3010, "-1978335212": -1978335212, "0x8A150011": 0x8A150011, "4294967295": 4294967295} {
		if got, err := parseExitCode(s); err != nil || got != want {
			t.Errorf("%s: %d, %v", s, got, err)
		}
	}
	for _, s := range []string{"4294967296", "-2147483649", "9223372036854775807", "x"} {
		if _, err := parseExitCode(s); err == nil {
			t.Errorf("%s: accepted", s)
		}
	}
}
