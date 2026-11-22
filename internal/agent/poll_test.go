package agent

import (
	"testing"
	"time"
)

func TestPollUntil(t *testing.T) {
	n := 0
	if !pollUntil(time.Second, time.Millisecond, func() bool { n++; return n == 3 }) || n != 3 {
		t.Fatalf("became true on the 3rd call: n=%d", n)
	}
	start := time.Now()
	if pollUntil(30*time.Millisecond, 5*time.Millisecond, func() bool { return false }) {
		t.Fatal("never true")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("waited %s", d)
	}
	n = 0
	pollUntil(0, time.Hour, func() bool { n++; return false })
	if n != 2 {
		t.Fatalf("no time left: called %d times, want 2 (first and last check)", n)
	}
}

func TestAwaitAll(t *testing.T) {
	calls := map[int]int{}
	// 0 arrives at once, 1 on its 3rd check, 2 never.
	got := awaitAll(3, 50*time.Millisecond, time.Millisecond, func(i int) bool {
		calls[i]++
		return i == 0 || (i == 1 && calls[1] >= 3)
	})
	if len(got) != 1 || got[0] != 2 {
		t.Fatalf("missing %v", got)
	}
	if calls[0] != 1 {
		t.Fatalf("an arrived entry was checked again: %d", calls[0])
	}
	if awaitAll(0, time.Hour, time.Hour, func(int) bool { return false }) != nil {
		t.Fatal("nothing to wait for")
	}
}
