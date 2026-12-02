# Upgrading DSS Patcher

The server can be upgraded from its own console, with checks before and after, or from the command line. Agents upgrade through signed packages or by re-running the enrolment.

## From the console [~]

Settings → Server → **Software upgrade** (super admin): Check for updates, then Upgrade. Built and tested; not yet run on a real bank server.

1. **The request.** The server has no root rights and no internet, so it only writes a request: check, or apply version X. A helper run by root picks it up. The request folder sits inside a folder owned by root, so the server's own account cannot redirect what root reads.
2. **The release.** The helper downloads the release and installs it only if its signature verifies with the release key built into DSS Patcher and the tarball matches the signed checksums. A downgrade is refused, and so is a release that contains links or files outside its own folder.
3. **Checks before installing.** The new release's own server program, running as the server's account, checks a copy of the database: every migration applies, the SQLite integrity and foreign-key checks pass, the audit chain is intact, and every main console screen still reads its data. Settings, certificates and disk space are checked too. Any failure changes nothing.
4. **The install.** The usual installer runs with the options already remembered. It takes a verified backup first, keeps data, keys and settings, and puts the previous version back if it fails.
5. **Checks after installing.** The installed version, every service running again, and the same database checks on the migrated live data. If something fails after the install, the status says so and points to the recovery runbook.
6. **The record.** Every request and outcome is in the audit log, also when nobody is watching. A request that did not come from the console is flagged.

A proxy, if the server needs one to reach GitHub, goes in `/etc/offpatch/upgrade.env`. The first release that can do this, 0.10.25, is installed the usual way once.

## From the command line [x]

`git pull --ff-only && sudo ./install-ubuntu.sh --backup-keep 3`, or from the release tarball after checking it with `sha256sum -c`. The role and every option are remembered.

## Clocks and certificates that fix themselves [x]

An isolated server often has no internet time, and a wrong clock breaks sign-in codes and certificates.

- The console says when sign-in codes fail because of the server's clock or time zone.
- The installer sets the time zone and clock. When the clock is not synchronised and no time server is given, it tries the network's own DNS servers and gateway, usually the domain controllers.
- A server certificate dated in the future is reissued automatically, with a critical alert.
- A certificate authority dated in the future is replaced only when the clock is synchronised and no endpoint uses it. PCs on a new certificate authority enrol again by themselves.
- Endpoint certificates up to 48 hours early are accepted, and the agent describes clock differences in plain words.

## Release signing [x]

Every release from 0.10.25 on carries a signature over its checksums, made with Dataspace Security's release key. The console upgrade refuses a release without it, so a server only installs releases built by the vendor.
