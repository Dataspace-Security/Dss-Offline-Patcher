package main

// pmctl doctor: can this acquisition host reach the sites pmctl auto uses?
//
// One small request per site (a 1-byte range, so the 20 MB winget index is
// not downloaded) through the same guarded client as pmctl auto, reporting
// for each: DNS, the proxy used, who issued the TLS certificate, the HTTP
// answer and the time taken. It also says whether TLS inspection is likely
// (certificates issued by an inspecting firewall or proxy). pmctl verifies
// every file by signature and SHA-256, so inspection does not weaken that,
// but the firewall must let these sites through and its CA must be trusted
// by this machine.

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"offpatch/internal/acquire"
)

type doctorResult struct {
	Host    string
	URL     string
	DNS     string
	Proxy   string
	Issuer  string // leaf certificate issuer
	Root    string // root of the verified chain
	HTTP    string
	Took    time.Duration
	OK      bool
	Problem string
}

func doctorCmd(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	cfgPath := fs.String("config", "acquire.json", "auto-acquisition config (its sites and allowed_source_hosts); built-in sites if absent")
	timeout := fs.Duration("timeout", 20*time.Second, "time allowed per site")
	fs.Parse(args)
	c, err := loadAutoConfig(*cfgPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Printf("%s not found: checking the built-in sites\n\n", *cfgPath)
		c = &autoConfig{}
	}
	if err := setupNet(c); err != nil {
		return err
	}
	hc := c.guarded(acquire.DefaultHTTPClient())
	hc.Timeout = *timeout
	targets := doctorTargets(c)
	res := make([]doctorResult, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, u := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res[i] = doctorProbe(context.Background(), hc, u)
		}()
	}
	wg.Wait()
	failed := printDoctor(os.Stdout, res)
	if failed > 0 {
		return fmt.Errorf("%d of %d sites not reachable", failed, len(res))
	}
	return nil
}

// doctorTargets: one URL per site pmctl auto may use, in a stable order.
func doctorTargets(c *autoConfig) []string {
	index := acquire.DefaultWingetURL
	if c.Intel != nil && c.Intel.WingetURL != "" {
		index = c.Intel.WingetURL
	}
	urls := []string{
		index,
		orDefault(c.WingetManifestsURL, acquire.DefaultWingetManifestsURL) + "/g/Google/Chrome/",
		orDefault(c.CatalogURL, acquire.DefaultCatalogURL) + "/",
		orDefault(c.MSRCURL, acquire.DefaultMSRCURL) + "/",
		"https://catalog.s.download.windowsupdate.com/", // where the Catalog's download links point
		"https://download.microsoft.com/",
	}
	for _, a := range c.Apps {
		urls = append(urls, a.Version.URL)
		if u, err := url.Parse(strings.ReplaceAll(a.DownloadURL, "{version}", "0")); err == nil && u.Host != "" {
			urls = append(urls, "https://"+u.Host+"/") // the file itself depends on the version
		}
	}
	for _, h := range c.AllowedSourceHosts {
		if h != "default" && !strings.ContainsAny(h, "*/ ") {
			urls = append(urls, "https://"+h+"/")
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if raw == "" || err != nil || u.Host == "" || seen[strings.ToLower(u.Host)] {
			continue
		}
		seen[strings.ToLower(u.Host)] = true
		out = append(out, raw)
	}
	return out
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return strings.TrimRight(v, "/")
}

// doctorProbe checks one site with a single request (no retries).
func doctorProbe(ctx context.Context, hc *http.Client, raw string) doctorResult {
	r := doctorResult{URL: raw, DNS: "-", Proxy: "none", Issuer: "-", HTTP: "-"}
	u, err := url.Parse(raw)
	if err != nil {
		r.Problem = err.Error()
		return r
	}
	r.Host = u.Hostname()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		r.Problem = err.Error()
		return r
	}
	req.Header.Set("User-Agent", acquire.DefaultUserAgent)
	req.Header.Set("Range", "bytes=0-0")
	proxy, _ := http.ProxyFromEnvironment(req)
	if proxy != nil {
		r.Proxy = proxy.Host
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	addrs, derr := net.DefaultResolver.LookupHost(dctx, r.Host)
	cancel()
	switch {
	case derr == nil:
		r.DNS = fmt.Sprintf("%d addr", len(addrs))
	case proxy != nil:
		r.DNS = "via proxy" // the proxy resolves names; fine
	default:
		r.DNS = "failed"
		r.Problem = "DNS: " + derr.Error()
		return r
	}
	start := time.Now()
	resp, err := hc.Do(req)
	r.Took = time.Since(start).Round(time.Millisecond)
	if err != nil {
		r.Problem = doctorExplain(err)
		return r
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		r.Issuer = certName(resp.TLS.PeerCertificates[0].Issuer.CommonName, resp.TLS.PeerCertificates[0].Issuer.Organization)
		if ch := resp.TLS.VerifiedChains; len(ch) > 0 && len(ch[0]) > 0 {
			root := ch[0][len(ch[0])-1].Subject
			r.Root = certName(root.CommonName, root.Organization)
		}
	}
	r.HTTP = fmt.Sprint(resp.StatusCode)
	switch c := resp.StatusCode; {
	case c == http.StatusProxyAuthRequired:
		r.Problem = "the proxy wants a login (HTTP 407)"
	case c == http.StatusTooManyRequests:
		r.Problem = "rate limited right now (HTTP 429): too many requests from this address"
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			r.Problem += "; retry after " + ra
		}
	case c >= 500:
		r.Problem = fmt.Sprintf("the site answered HTTP %d (its side)", c)
	default:
		r.OK = true // 2xx-4xx: reachable (a 404 on a probe URL is fine)
	}
	return r
}

func certName(cn string, org []string) string {
	if cn == "" && len(org) > 0 {
		return org[0]
	}
	return cn
}

// doctorExplain turns a connection error into a likely cause.
func doctorExplain(err error) string {
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var hn x509.HostnameError
	var ne net.Error
	switch {
	case errors.Is(err, acquire.ErrNetworkRefused):
		return err.Error()
	case errors.As(err, &ua):
		return "certificate not trusted (issued by " + certName(ua.Cert.Issuer.CommonName, ua.Cert.Issuer.Organization) +
			"): a TLS-inspecting firewall or proxy whose CA is not installed on this machine?"
	case errors.As(err, &ci) && ci.Reason == x509.Expired:
		return "certificate expired or not yet valid: check this machine's clock (" + time.Now().UTC().Format(time.RFC3339) + ")"
	case errors.As(err, &hn):
		return "certificate is for another name: a wrong address, or something intercepting the connection"
	case errors.As(err, &ne) && ne.Timeout():
		return "timed out: a firewall may be dropping the connection"
	}
	return err.Error()
}

// knownInspectors: names found in the certificates that TLS-inspecting
// firewalls and proxies issue on the fly.
var knownInspectors = []string{"fortinet", "fortigate", "palo alto", "zscaler", "sophos", "check point", "checkpoint",
	"blue coat", "bluecoat", "forcepoint", "websense", "netskope", "trend micro", "barracuda", "mcafee", "skyhigh",
	"kaspersky", "eset", "avast", "bitdefender", "smoothwall", "watchguard", "sonicwall", "untangle", "cisco umbrella", "squid"}

// tlsInspection: a reason to think TLS is inspected, or "".
func tlsInspection(res []doctorResult) string {
	issuers := map[string]int{}
	n := 0
	for _, r := range res {
		if r.Issuer == "-" || r.Issuer == "" {
			continue
		}
		n++
		issuers[r.Issuer]++
		for _, name := range []string{r.Issuer, r.Root} {
			l := strings.ToLower(name)
			for _, k := range knownInspectors {
				if strings.Contains(l, k) {
					return fmt.Sprintf("likely: %s's certificate comes from %q", r.Host, name)
				}
			}
		}
	}
	// GitHub and Microsoft use different public CAs: one issuer for every
	// site means something in between re-signs them.
	if n >= 3 && len(issuers) == 1 {
		for is := range issuers {
			return fmt.Sprintf("likely: all %d sites have certificates issued by %q", n, is)
		}
	}
	return ""
}

func printDoctor(w io.Writer, res []doctorResult) (failed int) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SITE\tDNS\tPROXY\tTLS ISSUED BY\tHTTP\tTIME\tRESULT")
	for _, r := range res {
		result := "ok"
		if !r.OK {
			result = "FAILED: " + r.Problem
			failed++
		}
		took := "-"
		if r.Took > 0 {
			took = r.Took.String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Host, r.DNS, r.Proxy, truncate(r.Issuer, 40), r.HTTP, took, result)
	}
	tw.Flush()
	fmt.Fprintln(w)
	if why := tlsInspection(res); why != "" {
		fmt.Fprintf(w, "TLS inspection: %s.\n  pmctl still checks every file by signature and SHA-256, so this does not weaken verification;\n  the firewall must allow the sites above and its CA must be trusted by this machine.\n", why)
	} else {
		fmt.Fprintln(w, "TLS inspection: not detected.")
	}
	if p := proxyNote(res); p != "" {
		fmt.Fprintln(w, p)
	}
	fmt.Fprintf(w, "%d of %d sites reachable.\n", len(res)-failed, len(res))
	return failed
}

func proxyNote(res []doctorResult) string {
	var ps []string
	for _, r := range res {
		if r.Proxy != "none" && !slices.Contains(ps, r.Proxy) {
			ps = append(ps, r.Proxy)
		}
	}
	if len(ps) == 0 {
		return "Proxy: none (HTTPS_PROXY / NO_PROXY not set)."
	}
	return "Proxy: " + strings.Join(ps, ", ") + " (from HTTPS_PROXY / NO_PROXY)."
}

func truncate(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}
