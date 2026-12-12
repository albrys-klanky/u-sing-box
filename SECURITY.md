# Security Policy / Политика безопасности

## Reporting a Vulnerability / Как сообщить об уязвимости

**Please do not open a public GitHub issue for security vulnerabilities.**

Please report suspected vulnerabilities privately using GitHub **Private Vulnerability Reporting** in the **Security** tab of `albrys-klanky/u-sing-box` (*Security → Advisories → Report a vulnerability*).

**Пожалуйста, не публикуйте уязвимости в открытых GitHub Issues.**

Используйте кнопку **Report a vulnerability** на вкладке **Security** этого репозитория для приватного уведомления.

## Scope / Область действия

- **In scope (u-sing-box additions):**
  - Native `"amneziawg"` endpoint (`option/amneziawg.go`, `transport/amneziawg/`, `protocol/amneziawg/`, `include/amneziawg*.go`)
  - Isolated AmneziaWG engine (`third_party/wireguard-awg`)
  - Build/CI scripts specific to `u-sing-box`
- **Upstream `SagerNet/sing-box`:**
  - Vulnerabilities purely in unmodified upstream `SagerNet/sing-box` components (including unmodified `transport/wireguard` and `protocol/wireguard`) should also be reported upstream according to `SagerNet/sing-box` security guidance once coordinated.

## Sensitive Data Warning / Важное предупреждение

Never include real WireGuard/AmneziaWG private keys, `header_protection_key`, Cloudflare WARP credentials, server passwords, or GitHub tokens in issues, pull requests, logs, or packet captures.
