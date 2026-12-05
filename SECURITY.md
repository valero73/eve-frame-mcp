# Security design

Summary of the controls built into `eve-frame-mcp`. The goal is a server that can only ever show one window, to one authenticated caller, and that is off until you turn it on.

## Scope limits
- Captures the EVE client window only, by window handle and process ID using `PrintWindow(PW_RENDERFULLCONTENT)`. Not a desktop grab, not a crop.
- Errors, never a desktop fallback, if EVE is not found, is minimized, is overlapped by another visible top-level window, or the capture is blank.
- Max 1 frame per second (global throttle), max 1280 px on the long edge, JPEG kept in memory only. Nothing is written to disk by the server.
- Runs as the standard user with no elevation. No input injection and no reading of other processes' memory.

## Network
- **Fail-closed bind.** `bind_host` must be the literal `127.0.0.1` or a literal IPv4 address in `100.64.0.0/10` (the shared address range many private mesh VPNs use). Hostnames, `0.0.0.0`, IPv6 and LAN addresses are refused. A probe socket confirms the address is on a local interface, otherwise the server exits with code 2. There is no fallback.
- Strict Host and Origin allowlist (exact match), DNS-rebinding protection on, request body capped at 64 KiB, only `/mcp` is served and there is no health endpoint.
- Plain HTTP. Acceptable on loopback; on any other address, run it only over an encrypted private link.

## Authentication
- Bearer token from `secrets.token_urlsafe(32)`, stored in a user-only-ACL file. Accepted only from the `Authorization` header (query strings are ignored).
- Compared with `hmac.compare_digest` over SHA-256 digests. Never logged, never returned.
- 5 failed attempts per source IP within 60 seconds causes a 5-minute lockout.
- `rotate-token.ps1` writes a new token; restart the server and the old one stops working. Rotate on every enable, on suspected exposure, and at least every 30 days.

## Operations
- **Off by default.** Setup creates a `disabled` flag that is checked on every request (503 while present). `stop-eve-frame-mcp.ps1` is the kill switch.
- No autostart of any kind: no scheduled task, Run key, Startup shortcut or service.
- Access log (time, source IP, tool, auth ok/fail/locked, HTTP status), rotating, 256 KiB x 3. No tokens or image data are logged.
- Dependencies are hash-pinned (`pip install --require-hashes -r requirements.txt`).

## Reporting
Open an issue on this repo for anything security related.
