package server

import (
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"offpatch/internal/store"
)

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{
		"/deployments/d-1?tab=log": "/deployments/d-1?tab=log",
		"/":                        "/",
		"":                         "/",
		"https://evil.example/":    "/",
		"//evil.example/":          "/",
		"/\\evil.example/":         "/",
		"/\t/evil.example/":        "/",
		"/\r\n/evil.example/":      "/",
		"\\\\evil.example":         "/",
		"javascript:alert(1)":      "/",
		"/%2F%2Fevil.example":      "/",
	} {
		if got := safeReturn(in); got != want {
			t.Errorf("safeReturn(%q) = %q, want %q", in, got, want)
		}
	}
}

// Header injection through a recipient's display name or control characters.
func TestBuildMessageAddressInjection(t *testing.T) {
	raw := buildMessage("pm@bank.example\r\nBcc: a@x.example", []string{`"Ops\vX" <ops@bank.example>`, "sec@bank.example\nBcc: b@x.example"},
		"s\x00ubj ect", "body\n", time.Now())
	m, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("not a valid message: %v\n%s", err, raw)
	}
	if m.Header.Get("Bcc") != "" || strings.Contains(string(raw), "\nBcc:") || strings.Contains(string(raw), "\x00") {
		t.Fatalf("header injection:\n%q", raw)
	}
}

func TestNotifyFilePaths(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	os.WriteFile(ca, []byte("x"), 0o600)
	for _, p := range []string{"ca.pem", dir + "/../" + filepath.Base(dir) + "/ca.pem", dir + "//ca.pem", "/dev/null"} {
		if _, err := readNotifyFile(p); err == nil {
			t.Errorf("readNotifyFile(%q) accepted", p)
		}
	}
	if _, err := readNotifyFile(ca); err != nil {
		t.Errorf("readNotifyFile(%q): %v", ca, err)
	}
	if err := checkNotifyFileDir("email.ca_file", ca, []string{dir}); err != nil {
		t.Errorf("inside: %v", err)
	}
	for _, p := range []string{"/etc/passwd", filepath.Join(t.TempDir(), "ca.pem"), dir} {
		if err := checkNotifyFileDir("email.ca_file", p, []string{dir}); err == nil {
			t.Errorf("checkNotifyFileDir(%q) accepted", p)
		}
	}
	// A link inside the allowed directory cannot lead out of it.
	if err := os.Symlink("/etc/hostname", filepath.Join(dir, "link.pem")); err == nil {
		if err := checkNotifyFileDir("email.ca_file", filepath.Join(dir, "link.pem"), []string{dir}); err == nil {
			t.Error("symlink out of the allowed directory accepted")
		}
	}
	// The console can set a CA file only inside the allowed directories;
	// one already configured (pmserver.json) is kept as is.
	cur := store.NotifySettings{Webhook: &store.WebhookChannel{URL: "https://siem/hook", CAFile: "/etc/ssl/bank.pem"}}
	v := viewOf(cur)
	if _, _, err := settingsOf(v, cur, []string{dir}); err != nil {
		t.Errorf("unchanged CA file refused: %v", err)
	}
	v.Webhook.CAFile = "/etc/shadow"
	if _, _, err := settingsOf(v, cur, []string{dir}); err == nil || !strings.Contains(err.Error(), "notify_file_dirs") {
		t.Errorf("CA file outside the allowed directories: %v", err)
	}
	v.Webhook.CAFile = ca
	if _, _, err := settingsOf(v, cur, []string{dir}); err != nil {
		t.Errorf("CA file inside the allowed directories: %v", err)
	}
}
