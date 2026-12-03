#!/bin/sh
# Offline guarantee, part 1: no networking crate in the dependency tree and no networking code in our sources.
# Part 2 (ci/offline_test.sh) runs the tests with the network cut off.
set -eu
cd "$(dirname "$0")/.."
banned='^(reqwest|hyper|hyper-util|h2|h3|http|http-body|tokio|mio|socket2|ureq|curl|curl-sys|isahc|surf|attohttpc|native-tls|openssl|openssl-sys|rustls|rustls-webpki|webpki-roots|tungstenite|tokio-tungstenite|url|trust-dns-resolver|hickory-resolver|async-std|smol|libp2p|quinn)$'
deps=$(cargo tree --locked --offline -e normal,build --prefix none --format '{p}' | awk '{print $1}' | sort -u)
bad=$(printf '%s\n' "$deps" | grep -E "$banned" || true)
if [ -n "$bad" ]; then echo "networking crates in the dependency tree:"; echo "$bad"; exit 1; fi
if grep -rnE 'std::net|TcpStream|TcpListener|UdpSocket|ToSocketAddrs|_PROXY' eggy_recover/src eggy_keys_core/src; then
  echo "networking code found (above)"; exit 1
fi
# The only process the tool starts is /bin/stty (to hide the typed code).
other=$(grep -rn 'Command::new' eggy_recover/src eggy_keys_core/src | grep -v 'Command::new("/bin/stty")' || true)
if [ -n "$other" ]; then echo "unexpected process start:"; echo "$other"; exit 1; fi
echo "offline check ok: $(printf '%s\n' "$deps" | wc -l | tr -d ' ') crates, none networking"
