#!/bin/sh
set -eu
root="$1"
install -d "$root/usr/lib/aegistrace" "$root/usr/bin"
python3 -m pip install --no-compile --no-deps --target "$root/usr/lib/aegistrace" dist/aegistrace-*.whl
rm -rf "$root/usr/lib/aegistrace/bin"
install -Dm755 packaging/launcher "$root/usr/bin/aegistrace"
install -Dm644 packaging/aegistrace.service "$root/usr/lib/systemd/system/aegistrace.service"
install -Dm644 packaging/aegistrace.sysusers "$root/usr/lib/sysusers.d/aegistrace.conf"
install -Dm644 packaging/aegistrace.tmpfiles "$root/usr/lib/tmpfiles.d/aegistrace.conf"
install -Dm644 LICENSE "$root/usr/share/licenses/aegistrace/LICENSE"
