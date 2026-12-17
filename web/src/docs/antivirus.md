# Antivirus and code signing

Antivirus software can block the DSS Patcher agent. This is a false positive. This page explains why it happens, how to get a PC working again, and how to stop it happening.

## Why antivirus flags the agent

Machine-learning and reputation engines, such as Trend Micro Apex One or Antivirus+, treat a program as suspicious when it:

- is unsigned, or signed by a publisher the PC does not trust;
- is new, with no reputation, and was downloaded from a browser;
- runs as SYSTEM, downloads programs, starts installers and replaces its own file.

A patch agent does all of these by design. What the person sees:

- "Suspicious File Blocked";
- "Windows cannot access the specified device, path, or file" (the file was already quarantined);
- the download appearing to succeed and the file being gone a moment later, before the installer can check it;
- an agent service that stops or shows "Disabled" right after it starts.

## Get a PC working again [x]

1. Confirm the file is the real agent. Compare the SHA-256 of the quarantined file with the copy on the server (Endpoints → Add endpoints) or the one in the release notes.
2. Restore it and add exceptions:
   - the program `C:\Program Files\offpatch\pmagent.exe`;
   - the folders `C:\Program Files\offpatch\` and `C:\ProgramData\offpatch\`;
   - the service `offpatch-agent`;
   - for machine-learning detections, the file's SHA-256, or better, the signing certificate.
3. Run the enrolment again on the PC. It repairs the service in place.
4. Send the detection name and scan type to support, so the vendor can report the false positive.

The install command stops at the download if the file does not survive on the PC, names antivirus as the cause and prints the SHA-256 an exception is written against. It and the setup also check the service 15 seconds after it starts. If it was stopped or disabled, they show what Windows recorded and the exceptions to ask for.

## Signing the agent [~]

A signed agent can be trusted by its publisher, which also covers every later version. All three ways keep the bank offline.

| Way | Who signs | What the PCs need | Each release |
|---|---|---|---|
| The server signs (the default) | The DSS Patcher server itself, with a code-signing-only certificate it creates; the key is readable by root only | The bank's IT deploys the certificate once by Group Policy, to Trusted Root and Trusted Publishers, and trusts that publisher in the antivirus | Automatic, also on console upgrades |
| The bank signs (`--agent-exe`) | The bank, with its own internal certificate authority | Usually already trusted on domain PCs | Sign each new agent version |
| The vendor signs | Dataspace Security, with a publicly trusted certificate | Nothing | Automatic |

Server signing and bank signing are available today. Vendor signing is supported by the release build but needs the certificate, so releases are not yet signed this way.

## Server signing [~]

A server signs the agent by default, from the first install and on every console upgrade: nothing to turn on. A server installed before this was the default starts signing the next time `install-ubuntu.sh` runs (a console upgrade counts).

1. Endpoints → Add endpoints shows "pmagent.exe is signed by this server" with the certificate's thumbprint.
2. The Windows install command and setup install that certificate on each PC themselves, into **Trusted Root Certification Authorities** and **Trusted Publishers**, and refuse to run an agent it did not sign. Where Group Policy forbids that, they say so and carry on, and the bank's IT deploys the certificate by Group Policy instead (download it on the same page).
3. Trust that publisher in the antivirus console.
4. Re-run the enrolment, or the setup, once on PCs installed before — their agent is still the unsigned copy.
5. Turn it off with `sudo ./install-ubuntu.sh --no-sign-agent` (remembered; the certificate stays on the server).
5. On a PC, `Get-AuthenticodeSignature "C:\Program Files\offpatch\pmagent.exe"` must show **Valid**.

The signature has no timestamp, because there is no time-stamping service offline. It is valid while the certificate is, which is 10 years.

## Reporting a false positive

Dataspace Security reports each flagged release to Trend Micro (Detection Re-evaluation) and to Microsoft (file submission). A bank that is a Trend Micro customer can also open a case with Trend Micro support, which is often faster.
