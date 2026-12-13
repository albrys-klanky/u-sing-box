## Summary
<!-- Describe the change and motivation -->

## Verification & Isolation Checklist
- [ ] `transport/wireguard` and `protocol/wireguard` remain unmodified (`git diff` vs upstream tag is empty)
- [ ] `go.mod` contains no `replace` directive for `github.com/sagernet/wireguard-go`
- [ ] Builds pass both with `-tags with_awg` and without `with_awg` (stub check)
- [ ] Relevant unit / `-race` / `netns` E2E tests pass (`./scripts/e2e-awg-netns.sh` when applicable)
- [ ] No private keys, `header_protection_key`, WARP credentials, passwords, or tokens are included
