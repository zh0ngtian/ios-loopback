#!/bin/sh
set -eu
ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ZIG_BIN="${ZIG_BIN:-$(command -v zig || true)}"

if [ -z "$ZIG_BIN" ]; then
  echo "error: zig is required to cross-compile aarch64-unknown-linux-musl" >&2
  exit 1
fi

TMP_WRAP="$(mktemp -d)"
trap 'rm -rf "$TMP_WRAP"' EXIT

cat > "$TMP_WRAP/zig-cc-musl.sh" << EOF
#!/bin/sh
for a in "\$@"; do
  case "\$a" in
    --target=aarch64-unknown-linux-musl|-mfix-cortex-a53-*) ;;
    *) set -- "\$@" "\$a" ;;
  esac
  shift
done
exec "$ZIG_BIN" cc -target aarch64-linux-musl "\$@"
EOF
cat > "$TMP_WRAP/zig-ar.sh" << EOF
#!/bin/sh
exec "$ZIG_BIN" ar "\$@"
EOF
chmod +x "$TMP_WRAP/zig-cc-musl.sh" "$TMP_WRAP/zig-ar.sh"

cd "$ROOT_DIR"
export CC_aarch64_unknown_linux_musl="$TMP_WRAP/zig-cc-musl.sh"
export AR_aarch64_unknown_linux_musl="$TMP_WRAP/zig-ar.sh"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$TMP_WRAP/zig-cc-musl.sh"
export RUSTFLAGS="-C link-self-contained=no -C target-feature=+crt-static"

if command -v rustup >/dev/null 2>&1 && rustup target list --installed | grep -Fxq "aarch64-unknown-linux-musl"; then
  cargo build --locked --release --target aarch64-unknown-linux-musl
else
  RUSTC_BOOTSTRAP=1 cargo build -Z build-std=std,panic_abort --locked --release --target aarch64-unknown-linux-musl
fi

mkdir -p "$ROOT_DIR/dist"
OUT="$ROOT_DIR/dist/ios-loopback-aarch64-unknown-linux-musl"
cp "$ROOT_DIR/target/aarch64-unknown-linux-musl/release/ios-loopback" "$OUT"
chmod +x "$OUT"

cd "$ROOT_DIR/dist"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum ios-loopback-aarch64-unknown-linux-musl > SHA256SUMS.txt
else
  shasum -a 256 ios-loopback-aarch64-unknown-linux-musl > SHA256SUMS.txt
fi

file "$OUT"
cat SHA256SUMS.txt
