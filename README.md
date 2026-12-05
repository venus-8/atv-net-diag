# AtvNetDiag («Сеть»)

tvOS app that checks how an Apple TV sees the network: Cloudflare and Yandex
egress IPs, device addresses, system DNS resolvers / mode, NAT64/CLAT discovery,
and direct vs system name lookups.

## Requirements

- macOS with Xcode that includes the tvOS 26 SDK
- [XcodeGen](https://github.com/yonaskolb/XcodeGen): `brew install xcodegen`
- A paired Apple TV (or the tvOS Simulator) for Run

## Build

Run every command from this directory (the one that contains `project.yml`).
The `.xcodeproj` is generated and not committed:

```sh
xcodegen generate
open AtvNetDiag.xcodeproj
```

Or: `make local` (checks for xcodegen, generates, opens).

In Xcode, select the `AtvNetDiag` scheme, pick your Apple TV as the destination,
and press Run. The home-screen name is **Сеть**.

Signing is Automatic. `project.yml` does not set `DEVELOPMENT_TEAM`.
In Xcode, pick your team under Signing & Capabilities before Run on a device.
The bundle id is `app.atvnetdiag`; change `PRODUCT_BUNDLE_IDENTIFIER` in
`project.yml` if you need a different one.

## Layout

- `AtvNetDiag/` — Swift/C sources and assets
- `project.yml` — XcodeGen spec (source of truth for the project)
- `scripts/project-generation.sh` — version xcconfig + stale-project guard
- `Config/` — generated (`Version.xcconfig`); gitignored
