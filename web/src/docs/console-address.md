# The console's address and certificate

By default the console answers on `https://dsspatcher.local:8443` and on the server's IP address, with a certificate the server's own internal CA issued. A browser that has never been told to trust that CA shows **Not secure**, and endpoint security that judges a download by where it came from sees an address it has never heard of.

That default is deliberate for agents and wrong for browsers. This page is how to give the console a real name and a certificate the PCs already trust, without touching anything the agents depend on.

## The name is for browsers; agents use the IP [x]

These are two separate settings and they are worth keeping straight:

| Setting | Who uses it | Default |
|---|---|---|
| `server_name` (`--domain`) | Browsers, opening the console | `dsspatcher.local` |
| `agent_url` (`--agent-url`) | Endpoints, enrolling and checking in | `https://<the server's IP>:8443` |

Agents never use the server name. They are given a URL at enrolment and they keep it — an agent cannot be told a new one later. That is why endpoints need no DNS record and no hosts-file line, and why changing the console's name does not disturb a single enrolled PC.

The consequence matters for antivirus: **giving the console a name does not change where the one-line install command downloads from.** That command uses `agent_url`, which is still the IP. See "Moving the agent download too" below.

## Choose a certificate [x]

| Option | Use when | How |
|---|---|---|
| Internal CA in the browsers | No public name, managed Windows PCs | Distribute `/etc/offpatch/pki/ca.pem` by Group Policy, to Trusted Root Certification Authorities |
| **The bank's own certificate** | The bank's PKI issues server certificates — the usual answer in an isolated network | `--public-cert FILE --public-key FILE [--public-domain NAME]` |
| Let's Encrypt | The name is in public DNS and the server can reach the internet, or its DNS provider | `--public-domain NAME [--acme-challenge auto\|http\|cloudflare]` |

The bank's own certificate needs no certbot and no internet:

```bash
sudo ./install-ubuntu.sh --public-domain patcher.bank.example --public-cert fullchain.pem --public-key key.pem
```

`--public-cert` is the PEM chain with the server certificate first, then the intermediates; `--public-key` its unencrypted key. The installer checks that the key matches the certificate, that it has not expired and that the chain is in order, then copies both to `/etc/offpatch/pki/public/`. To renew, re-run with the new files — pmserver picks them up within a minute, with no restart.

Where the name is in public DNS but the server is not reachable from outside, Let's Encrypt still works through a DNS-01 challenge:

```bash
sudo ./install-ubuntu.sh --public-domain patch.example.com --acme-challenge cloudflare --cloudflare-credentials /etc/offpatch/acme/cloudflare.ini
```

Only DNS has to be reachable, not the server. Renewal is automatic through `certbot.timer`.

## It changes nothing for agents [x]

The server picks its certificate per connection, so the public certificate reaches browsers only:

| Client | Certificate it gets | Client certificate |
|---|---|---|
| An agent (any version, any address) | Internal CA — the one it pins | Requested |
| Anything on a name that is not configured | Internal CA | Requested |
| A browser on the configured name | The public one | Not requested |

The agent API answers **421 Misdirected Request** on a connection that got the public certificate, so the two paths cannot be confused. Agents keep pinning the internal CA and keep using mutual TLS. A missing, expired or wrong-name public certificate is never served: the server logs an error and falls back to the internal certificate, so a half-written renewal cannot take the console down.

## Moving the agent download too [~]

If the point of the exercise is that nothing should arrive from a bare IP address, the agent URL has to move as well:

```bash
sudo ./install-ubuntu.sh --public-domain patcher.bank.example --public-cert fullchain.pem --public-key key.pem --agent-url https://patcher.bank.example:8443
```

Weigh this before doing it. It means **every endpoint must resolve that name**, which is the DNS dependency the IP default exists to avoid: a DNS record that fails takes the fleet offline, where an IP does not. It also only affects PCs enrolled from then on — agents already enrolled keep the URL they were given.

## What this does and does not fix [~]

It removes two of the signals that make endpoint security distrust the download: the bare IP address and the untrusted certificate. It does not give the server or the agent a *reputation*. An engine that asks its vendor's cloud about this host still gets "never seen", and an internal-only name such as `.local` cannot be rated at all, nor can any public CA issue a certificate for it.

So: use a sub-domain of a domain the bank actually owns, pointed at the internal IP by internal DNS. That is the version of this that a reputation service can recognise. See [Antivirus and code signing](/docs/dss-patcher/antivirus/) for the exceptions that are still needed, and why signing alone does not settle it.

## Check it worked [x]

1. **Server** page: the server name, the agent URL, and the public certificate's issuer and expiry.
2. A browser on the name shows a padlock, with no warning and no certificate picker.
3. `sudo ./install-ubuntu.sh --status`.
4. An enrolled endpoint still checks in — it should, since nothing about its connection changed.

The alert `public_cert_expiring` warns 14 days before expiry and turns critical once the certificate has expired or become unusable. It closes itself when a valid certificate is loaded.
