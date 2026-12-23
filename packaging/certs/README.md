# Code-signing roots

`sslcom-code-signing-root.pem` is the root of the company's EV code-signing certificate
("DATASPACE SECURITY PRIVATE LIMITED", issued by SSL.com; the key is held in Azure Key Vault and
never leaves it). Windows trusts this root already; it is committed here because Linux tools do
not: `scripts/dist.sh` and `.github/workflows/sign-agent.yml` verify the signed `pmagent.exe`
against it (`pmserver check-agent-exe -roots`).

- Subject: `C=US, ST=Texas, L=Houston, O=SSL Corporation, CN=SSL.com EV Root Certification Authority RSA R2`
- SHA-256: `2E:7B:F1:6C:C2:24:85:A7:BB:E2:AA:86:96:75:07:61:B0:AE:39:BE:3B:2F:E9:D0:CC:6D:4E:F7:34:91:42:5C`
- Valid until 2042-05-30

Compare the fingerprint with SSL.com's published one before trusting a change to this file.
