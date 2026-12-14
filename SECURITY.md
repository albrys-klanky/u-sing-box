# Security Policy

## Reporting a Vulnerability

**Please do not open a public GitHub issue for suspected security vulnerabilities.**

Please report vulnerabilities privately using GitHub **Private Vulnerability Reporting** in the **Security** tab of `albrys-klanky/u-sing-box` (*Security → Advisories → Report a vulnerability*).

## Scope

- **In scope (`u-sing-box` additions):**
  - Native `"awg"` (AmneziaWG) endpoint packages (`option/awg.go`, `transport/awg/`, `protocol/awg/`, `include/awg*.go`)
  - Isolated AmneziaWG 3.1 engine (`github.com/albrys-klanky/u-wireguard-go`)
  - `u-sing-box` build, release, and CI workflows/scripts
- **Upstream `SagerNet/sing-box`:**
  - Vulnerabilities in unmodified upstream `SagerNet/sing-box` components (including unmodified `transport/wireguard/` and `protocol/wireguard/`) are tracked against upstream releases and should be coordinated with `SagerNet/sing-box` once assessed.

## Sensitive Data Hygiene

Never include real WireGuard/AmneziaWG private keys, `header_protection_key`, Cloudflare WARP credentials, server passwords, or GitHub tokens in issues, pull requests, logs, or packet captures.
