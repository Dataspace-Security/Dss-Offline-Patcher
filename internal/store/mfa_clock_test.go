package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"offpatch/internal/totp"
)

// A server set to local time with the wrong time zone (here India, +5:30)
// refused every code with only "wrong code". The code is still refused, but
// the error says how far the clocks are apart and the admins get an alert.
func TestMFAClockOffsetDiagnosis(t *testing.T) {
	s, now := mfaStore(t)
	ctx := context.Background()
	mkUser(t, s, byAdmin, "zed@bank.example", RoleUser)
	l, err := s.LoginPassword(ctx, "zed@bank.example", pw, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	en, err := s.MFAEnrollStart(ctx, "zed@bank.example")
	if err != nil {
		t.Fatal(err)
	}
	sec, _ := totp.DecodeSecret(en.SecretBase32)
	phone := now.Add(5*time.Hour + 30*time.Minute) // the phone's correct time
	if off, _ := totp.Offset(sec, totp.Code(sec, phone), *now, totp.MaxOffsetSteps); off != 19800 {
		t.Skipf("this random key repeats the code at another time (%ds); rare", off)
	}
	_, err = s.MFAEnrollConfirm(ctx, "zed@bank.example", totp.Code(sec, phone), l.Token)
	var co *ClockOffsetError
	if !errors.As(err, &co) || co.OffsetSeconds != 19800 || !errors.Is(err, ErrBadMFACode) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("enrolment with a 5:30 clock offset: %v", err)
	}
	if !strings.Contains(err.Error(), "wrong or expired code (server clock offset 19800s; server time 2026-10-18T09:00:00Z)") {
		t.Fatalf("message the console parses: %q", err.Error())
	}
	as, _ := s.ListAlerts(ctx, true)
	if len(as) != 1 || as[0].Kind != "clock_offset" || !strings.Contains(as[0].Message, "5 h 30 min") || !strings.Contains(as[0].Message, "behind") {
		t.Fatalf("alert: %+v", as)
	}
	// Within the accepted window nothing changes: enrolment works.
	if _, err := s.MFAEnrollConfirm(ctx, "zed@bank.example", totp.Code(sec, *now), l.Token); err != nil {
		t.Fatal(err)
	}

	// Sign-in: the phone 7 minutes behind the server.
	*now = now.Add(10 * time.Minute)
	if _, err := s.LoginPassword(ctx, "zed@bank.example", pw, time.Hour); err != nil {
		t.Fatal(err)
	}
	if off, _ := totp.Offset(sec, totp.Code(sec, now.Add(-7*time.Minute)), *now, totp.MaxOffsetSteps); off != -420 {
		t.Skipf("this random key repeats the code at another time (%ds); rare", off)
	}
	_, err = s.LoginMFA(ctx, "zed@bank.example", totp.Code(sec, now.Add(-7*time.Minute)), "", time.Hour)
	if !errors.As(err, &co) || co.OffsetSeconds != -420 || !errors.Is(err, ErrBadMFACode) {
		t.Fatalf("sign-in with the phone 7 min behind: %v", err)
	}
	// The right code still works after those failures.
	if _, err := s.LoginMFA(ctx, "zed@bank.example", totp.Code(sec, *now), "", time.Hour); err != nil {
		t.Fatalf("correct code: %v", err)
	}
}

func TestFmtOffset(t *testing.T) {
	for sec, want := range map[int64]string{19800: "5 h 30 min", -420: "7 min", 3600: "1 h", 20: "0 min", 20700: "5 h 45 min"} {
		if got := fmtOffset(sec); got != want {
			t.Errorf("%d: %q, want %q", sec, got, want)
		}
	}
}
