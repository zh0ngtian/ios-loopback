# ios-loopback

Single-binary, zero-runtime-dependency **Remote Pairing + RSD persistent tunnel**
toolchain for on-device iOS agents (such as [OpenMinis](https://github.com/OpenMinis/OpenMinis)
running Alpine Linux `aarch64` under `ish-arm64`).

- **Single ~1.6 MB static `aarch64-unknown-linux-musl` binary** — built on
  [`idevice`](https://crates.io/crates/idevice) + `ring` + TLS-PSK + `smoltcp`.
  No Python, no Node.js, no `utun` root privilege required.
- **Persistent shared daemon** (`/tmp/ios-loopback.sock`) — keeps the verified
  TLS-PSK tunnel alive across CLI calls and STDIO MCP calls (~60 ms per query),
  avoiding peer eviction and enabling **pure cellular (5G)** operation after a
  one-time 2–3 s offline window.
- **CLI + STDIO MCP server in one binary** — `ios-loopback <command>` for shell
  usage and `ios-loopback mcp` for JSON-RPC 2.0 STDIO MCP integration.

## Security model

- Pairing credentials (`pairing.plist`, containing an Ed25519 private key) are
  read strictly from local disk (`0600` recommended) and never transmitted over
  the network to any external server.
- Destructive commands (`install`, `uninstall`) require `--yes`.
- `launch` defaults to `kill_existing=false` so activating the host app never
  terminates the agent process.
- Official release binaries are built automatically from source on GitHub
  Actions with SHA-256 checksums and GitHub Build Provenance Attestations.

## Building locally (`aarch64-unknown-linux-musl`)

Requires Rust + [`zig`](https://ziglang.org/) (used as the C cross-compiler for
`ring` and the static musl linker):

```sh
./scripts/build-musl.sh
# Output: dist/ios-loopback-aarch64-unknown-linux-musl + SHA256SUMS.txt
```

## Cutting a release

Tagging and pushing `vX.Y.Z` triggers `.github/workflows/release.yml`, which:

1. Runs `cargo test --locked`.
2. Cross-compiles the static `aarch64-unknown-linux-musl` binary via `zig cc`.
3. Verifies `ELF 64-bit LSB executable, ARM aarch64 ... statically linked`.
4. Generates `SHA256SUMS.txt`, signs a GitHub Build Provenance Attestation, and
   publishes the GitHub Release.

After the release finishes, copy the tag and SHA-256 from `SHA256SUMS.txt` into
the companion `MinisSkills` skill (`scripts/setup.sh` and `references/PROVENANCE.md`).

## License

[Apache-2.0](LICENSE)
