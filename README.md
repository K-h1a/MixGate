# MixGate

[English](README.md) · [فارسی](README.fa.md)

A self-hosted VPN and tunnel management panel written in Go and React.

MixGate manages Linux kernel WireGuard, AmneziaWG, Xray-core, and MTProto proxies across multiple servers from a single web interface, alongside built-in reverse tunneling between relay and exit nodes.

## Features

- **Multi-node management:** Connect any number of exit servers (`node_mix`) and relay servers (`mixel`) over mTLS. Agents sync over typed RPC without remote shell execution.
- **VPN protocols:** Native Linux kernel WireGuard & AmneziaWG (`wgctrl` + `netlink`), Xray-core (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, Reality), MTProto Fake-TLS (`mtg/v2`), and OpenVPN / L2TP / IKEv2.
- **Multi-engine tunneling:** Manage relay-to-exit tunnels using either the built-in Go engine (TCP, TCP-Mux, WebSocket/WSS, KCP, QUIC, ICMP, direct forward) or managed official binaries for [Backhaul](https://github.com/Musixal/Backhaul), [Rathole](https://github.com/rathole-org/rathole), and [GOST v3](https://github.com/go-gost/gost).
- **Clients & subscriptions:** Attach multiple inbounds across different servers to a single client with shared traffic/expiry limits, groups, bulk editing, and a built-in subscription server with QR codes.
- **Routing & federation:** Reusable outbounds (WARP, WireGuard, VLESS, VMess), per-inbound routing rules, and remote `3x-ui` / MixGate panel linking.
- **Panel migration:** Import existing inbounds and users from `3x-ui`, `Marzban`, `PasarGuard`, or `Hiddify`.
- **Storage & backups:** Runs on SQLite by default or PostgreSQL for larger deployments, with encrypted `.mgbak` backups and optional nightly Telegram backups.

## Installation

### Linux (systemd)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Mrzinex/MixGate/main/scripts/install.sh)
```

The installer walks you through choosing ports (or generating random ones), picking SQLite or PostgreSQL, and optionally enrolling the local machine as your first VPN node. After installation, run `mix` in your terminal to open the management CLI.

### Docker Compose

```bash
git clone https://github.com/Mrzinex/MixGate.git
cd MixGate
docker compose up -d
docker compose logs -f mixgate
```

On first start, the initial admin credentials and login path are printed to the logs.

## Documentation

- [Architecture & Security](docs/architecture.md)
- [Tunnels & Engines](docs/tunnels.md)
- [Inbounds, Clients & Subscriptions](docs/inbounds-and-clients.md)
- [Migrating from Other Panels](docs/migration.md)
- [CLI & Operations](docs/cli-and-ops.md)
- [REST API & Webhooks](docs/api.md)

## Building from Source

Requires Go 1.24+ and Node.js 20+. All three binaries compile statically (`CGO_ENABLED=0`) for `amd64`, `arm64`, and `armv7`.

```bash
cd web && npm ci && npm run build && cd ..
go test -race ./...

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/mixgate-master ./cmd/master
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/node_mix ./cmd/node_mix
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/mixel ./cmd/mixel
```

## License

[MIT](LICENSE)
