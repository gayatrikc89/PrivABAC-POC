#!/usr/bin/env bash
# Fetches the exact upstream revisions used by the spike.
# deps: git, cargo/rustc (for circom), node/npm.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p vendor tools

clone_at() {
  local url="$1" dir="$2" rev="$3"
  if [ ! -d "vendor/$dir/.git" ]; then
    git clone --filter=blob:none --no-checkout "$url" "vendor/$dir"
  fi
  git -C "vendor/$dir" fetch --depth 1 origin "$rev"
  git -C "vendor/$dir" checkout --detach FETCH_HEAD
}

clone_tag() {
  local url="$1" dir="$2" tag="$3"
  if [ ! -d "vendor/$dir/.git" ]; then
    git clone --depth 1 --branch "$tag" "$url" "vendor/$dir"
  fi
}

clone_tag https://github.com/iden3/circom.git circom-src v2.2.3
clone_at https://github.com/iden3/circomlib.git circomlib 8852c3bc91e3ede890f2143f36457b25302abce2
clone_at https://github.com/zkemail/zk-email-verify.git zk-email-verify 066c8742a5e60519597697e579333b703ffa6ad2
clone_at https://github.com/zkemail/zk-jwt.git zk-jwt 3a50a9bb80020a5bf7964881dcf70286e22037ab
clone_tag https://github.com/tlsnotary/tlsn.git tlsn v0.1.0-beta.1
clone_at https://github.com/0xPARC/circom-ecdsa.git circom-ecdsa d87eb7068cb35c951187093abe966275c1839ead
clone_at https://github.com/sui-foundation/zklogin-ceremony-contributions.git zklogin-ceremony-contributions 4614557939df85b4633e052137945ecb54161349

# Include-path aliases expected by the zk-jwt and zk-email sources.
ln -sfn zk-email-verify/packages/circuits vendor/zk-email-circuits
ln -sfn zk-jwt/packages/circuits vendor/zk-jwt-circuits
mkdir -p vendor/node_modules/@zk-email
ln -sfn ../../zk-email-verify/packages/circuits vendor/node_modules/@zk-email/circuits

if [ ! -x tools/circom-2.2.3 ]; then
  (cd vendor/circom-src && cargo build --release)
  cp vendor/circom-src/target/release/circom tools/circom-2.2.3
fi

npm install --no-audit --no-fund
echo "vendor ready; circom: $(tools/circom-2.2.3 --version)"
