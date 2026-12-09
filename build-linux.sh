#!/bin/sh
set -eu

cd "$(dirname "$0")"
cargo build --locked --release --target x86_64-unknown-linux-gnu --features config-ui
release=target/x86_64-unknown-linux-gnu/release
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
install -d "$stage/DEBIAN" "$stage/usr/lib/fucknet" "$stage/usr/bin" "$stage/usr/share/applications"
install -m 644 packaging/debian/control "$stage/DEBIAN/control"
install -m 755 packaging/debian/postinst "$stage/DEBIAN/postinst"
install -m 755 "$release/mhcore" "$release/mhconfig" "$stage/usr/lib/fucknet/"
ln -s ../lib/fucknet/mhconfig "$stage/usr/bin/fucknet"
install -m 644 packaging/fucknet.desktop "$stage/usr/share/applications/"
mkdir -p dist
version=$(sed -n 's/^Version: //p' packaging/debian/control)
dpkg-deb --root-owner-group --build "$stage" "dist/fucknet_${version}_amd64.deb"
