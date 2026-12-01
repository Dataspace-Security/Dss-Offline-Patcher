package store

import (
	"context"
	"fmt"
	"time"

	"offpatch/internal/totp"
)

// ClockOffsetError is a wrong authenticator code that would be right at
// another time (totp.Offset): the server's clock or time zone, or the
// phone's clock, is probably wrong. A server without an internal NTP source,
// or set to local time with time zone UTC, refuses every code otherwise
// with nothing but "wrong code". The code is still refused.
//
// errors.Is(err, ErrBadMFACode) and errors.Is(err, ErrInvalid) both hold, so
// every caller keeps treating it as a wrong code. Error() keeps the "wrong
// or expired code" text and appends a fixed suffix the console parses:
// "(server clock offset <seconds>s; server time <RFC 3339 UTC>)".
type ClockOffsetError struct {
	// OffsetSeconds: how far the authenticator's clock is ahead of the
	// server's (negative: behind).
	OffsetSeconds int64
	ServerTime    time.Time
}

func (e *ClockOffsetError) Error() string {
	return fmt.Sprintf("%s (server clock offset %ds; server time %s)", ErrBadMFACode, e.OffsetSeconds, e.ServerTime.UTC().Format(time.RFC3339))
}

func (e *ClockOffsetError) Unwrap() []error { return []error{ErrBadMFACode, ErrInvalid} }

// clockOffset diagnoses a wrong code (nil when it matches no nearby time)
// and raises one open alert for the admins, who can fix the server clock.
func (s *Store) clockOffset(ctx context.Context, secret []byte, code string) *ClockOffsetError {
	now := s.Now()
	off, ok := totp.Offset(secret, code, now, totp.MaxOffsetSteps)
	if !ok {
		return nil
	}
	e := &ClockOffsetError{OffsetSeconds: off, ServerTime: now}
	dir := "behind"
	if off < 0 {
		dir = "ahead of"
	}
	s.RaiseAlert(ctx, "warning", "clock_offset", "server", "clock", fmt.Sprintf(
		"A two-step sign-in code was refused that matches a time %s away: the server's clock is probably %s the user's authenticator (server time %s). "+
			"Check with timedatectl, then re-run the installer with --ntp-server <bank NTP IP> (or --timezone <Area/City> --set-time \"YYYY-MM-DD HH:MM\").",
		fmtOffset(off), dir, now.UTC().Format("2006-01-02 15:04 UTC")))
	return e
}

// fmtOffset: "5 h 30 min", "7 min".
func fmtOffset(sec int64) string {
	if sec < 0 {
		sec = -sec
	}
	m := (sec + 30) / 60
	if m < 60 {
		return fmt.Sprintf("%d min", m)
	}
	if m%60 == 0 {
		return fmt.Sprintf("%d h", m/60)
	}
	return fmt.Sprintf("%d h %d min", m/60, m%60)
}
