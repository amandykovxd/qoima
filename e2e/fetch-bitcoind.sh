#!/bin/sh
# Fetches Bitcoin Core for the regtest end-to-end test and prints the path of
# bitcoind. The archive is checked against the SHA256 from the release's
# SHA256SUMS before anything is unpacked, also when it is already cached.
#
# Usage: BITCOIND_EXE=$(sh e2e/fetch-bitcoind.sh DIR)
set -eu
version=30.2
dir=${1:?usage: fetch-bitcoind.sh DIR}

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    file=bitcoin-$version-x86_64-linux-gnu.tar.gz
    sum=6aa7bb4feb699c4c6262dd23e4004191f6df7f373b5d5978b5bcdd4bb72f75d8 ;;
  Linux-aarch64)
    file=bitcoin-$version-aarch64-linux-gnu.tar.gz
    sum=73e76c14edc79808a0511c744d102ffbb494807ee90cbcba176568243254b532 ;;
  Darwin-arm64)
    file=bitcoin-$version-arm64-apple-darwin.tar.gz
    sum=c2ecab62891de22228043815cb6211549a32272be3d5d052ff19847d3420bd10 ;;
  *)
    echo "no pinned Bitcoin Core $version build for $(uname -s) $(uname -m); set BITCOIND_EXE" >&2
    exit 1 ;;
esac

mkdir -p "$dir"
cd "$dir"
if [ ! -f "$file" ]; then
  curl -fsSL --proto '=https' --tlsv1.2 -o "$file.part" "https://bitcoincore.org/bin/bitcoin-core-$version/$file"
  mv "$file.part" "$file"
fi
if command -v sha256sum >/dev/null; then
  got=$(sha256sum "$file" | cut -d' ' -f1)
else
  got=$(shasum -a 256 "$file" | cut -d' ' -f1)
fi
if [ "$got" != "$sum" ]; then
  echo "$file: SHA256 $got, expected $sum" >&2
  rm -f "$file"
  exit 1
fi
rm -rf "bitcoin-$version"
tar -xzf "$file" "bitcoin-$version/bin/bitcoind"
echo "$PWD/bitcoin-$version/bin/bitcoind"
