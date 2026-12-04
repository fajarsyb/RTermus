#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "============================================================"
echo " RustTerm Automated Feature Verification Suite"
echo " Workspace: $ROOT_DIR"
echo "============================================================"

echo ""
echo "[1/4] Frontend TypeScript typecheck & production build..."
npm run build

echo ""
echo "[2/4] Rust workspace unit & integration tests (strict -D warnings)..."
RUSTFLAGS="-D warnings" cargo test --offline --workspace

echo ""
echo "[3/4] End-to-end core feature smoke test (Phases 1-4)..."
cargo run --offline -p rustterm-core --example feature_smoke

echo ""
if [[ -n "${SSH_HOST:-}" && -n "${SSH_USER:-}" && -n "${SSH_PASS:-}" ]]; then
  echo "[4/4] Live SSH probe against ${SSH_USER}@${SSH_HOST}:${SSH_PORT:-22} (SSH_LEGACY=${SSH_LEGACY:-0})..."
  cargo run --offline -p rustterm-core --example ssh_probe
else
  echo "[4/4] Live SSH probe skipped (set SSH_HOST, SSH_USER, SSH_PASS, optional SSH_LEGACY=1 to run)."
fi

if [[ "${1:-}" == "--live-daemons" ]]; then
  echo ""
  echo "[EXTRA] Probing running RustTerm local daemons on 127.0.0.1..."
  if curl -fsS -I http://127.0.0.1:8080/ >/dev/null 2>&1; then
    echo "  [PASS] HTTP daemon reachable on 127.0.0.1:8080"
  else
    echo "  [SKIP] HTTP daemon not started on 127.0.0.1:8080"
  fi
  if echo "<188>RustTerm automated syslog probe" | nc -u -w1 127.0.0.1 1514 >/dev/null 2>&1; then
    echo "  [PASS] Syslog UDP probe sent to 127.0.0.1:1514"
  fi
  if printf "USER rustterm\r\nPASS rustterm\r\nPWD\r\nQUIT\r\n" | nc -w2 127.0.0.1 2121 2>/dev/null | grep -q "230"; then
    echo "  [PASS] FTP daemon authenticated on 127.0.0.1:2121"
  else
    echo "  [SKIP] FTP daemon not started on 127.0.0.1:2121"
  fi
fi

echo ""
echo "============================================================"
echo " ALL REQUESTED CHECKS COMPLETED SUCCESSFULLY"
echo "============================================================"
