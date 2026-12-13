# u-sing-box

A derivative fork of [SagerNet/sing-box](https://github.com/SagerNet/sing-box) (`v1.14.9`) with native, isolated **AmneziaWG 1.0 / 2.0 / 3.1** (`"amneziawg"`) endpoint support (`-tags with_awg`).

## Notice

This repository (`u-sing-box`, derivative binary `u-sing-box`, version `1.14.9-u-sing-box`) is an independent derivative fork of upstream `SagerNet/sing-box` (`v1.14.9`) distributed under the GPLv3 together with the upstream non-association and naming clause preserved in `LICENSE` (see `## License` below). It is **not** an official `SagerNet/sing-box` release and is not affiliated with SagerNet.

- Upstream `"wireguard"` (`transport/wireguard`, `protocol/wireguard`, `github.com/sagernet/wireguard-go`) is kept untouched and isolated.
- See [DESIGN.md](./DESIGN.md) and [REPORT.md](./REPORT.md) for architecture, JSON configuration options, build instructions ([`scripts/build-awg-linux-amd64.sh`](./scripts/build-awg-linux-amd64.sh)), and E2E test results.
- Upstream documentation: https://sing-box.sagernet.org

## License

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```