package agent

import "time"

// userARPWait bounds the wait for a per-user installer's Apps & features
// entry after the installer exits. Squirrel installers (Postman, Discord,
// GitHub Desktop) return from Setup.exe while Update.exe is still
// installing in the background and writes the entry last (B2, Postman).
var userARPWait, userARPPoll = 120 * time.Second, 3 * time.Second

// pollUntil calls ok every `every` until it reports true or `limit` has
// passed, and returns its last answer. ok is called at least once.
func pollUntil(limit, every time.Duration, ok func() bool) bool {
	deadline := time.Now().Add(limit)
	for {
		if ok() {
			return true
		}
		if !time.Now().Add(every).Before(deadline) {
			return ok()
		}
		time.Sleep(every)
	}
}

// awaitAll waits until has(i) is true for every i in [0, n), checking those
// still missing every `every`, for at most `limit` in total, and returns the
// indexes still missing then (nil when all arrived).
func awaitAll(n int, limit, every time.Duration, has func(int) bool) []int {
	missing := make([]int, n)
	for i := range missing {
		missing[i] = i
	}
	pollUntil(limit, every, func() bool {
		left := missing[:0]
		for _, i := range missing {
			if !has(i) {
				left = append(left, i)
			}
		}
		missing = left
		return len(missing) == 0
	})
	if len(missing) == 0 {
		return nil
	}
	return missing
}
