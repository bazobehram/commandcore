#!/bin/sh
# Only run in a disposable container with the three helper paths on tmpfs.
# This exercises the actual uninstaller and real file removal, not host services.
set -eu
[ "${COMMANDCORE_DISPOSABLE_UNINSTALL_SMOKE:-}" = true ] && [ -f /.dockerenv ] || exit 2
for path in /etc/commandcore /etc/systemd/system /run/commandcore; do
    grep -q " $path .* - tmpfs " /proc/self/mountinfo || exit 2
done
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export HOME="$root/home" XDG_CONFIG_HOME="$root/config" XDG_DATA_HOME="$root/data"
mkdir -p "$HOME" "$root/bin"
helper=/etc/commandcore/helper.key
policy=/etc/commandcore/agent-policy.json
unit=/etc/systemd/system/commandcore-helper.service
socket=/run/commandcore/helper.sock
for path in "$helper" "$policy" "$unit" "$socket"; do
    [ ! -e "$path" ] || exit 2
done
uninstaller="$1"
export PATH="$root/bin:$PATH"
assert_partial() {
    if /bin/sh "$uninstaller" --complete >"$root/out" 2>"$root/err"; then
        echo "Failed: complete uninstall reported success with helper residue" >&2
        exit 1
    fi
    grep -q 'Partial uninstall:' "$root/err"
    if grep -q 'helper cleanup complete' "$root/out"; then exit 1; fi
    [ -e "$helper" ]
}
touch "$helper" "$policy" "$unit" "$socket"
printf '#!/bin/sh\nexit 1\n' >"$root/bin/sudo"
chmod +x "$root/bin/sudo"
assert_partial
# A helper command can report success without actually deleting anything.
printf '#!/bin/sh\nexit 0\n' >"$root/bin/sudo"
assert_partial
# Missing sudo must also report partial status without touching the helper.
if PATH="$root/bin-missing" /bin/sh "$uninstaller" --complete >"$root/out" 2>"$root/err"; then
    echo 'Failed: complete uninstall claimed success without sudo' >&2
    exit 1
fi
grep -q 'Partial uninstall:' "$root/err"
if grep -q 'helper cleanup complete' "$root/out"; then exit 1; fi
[ -e "$helper" ]

# Simulate systemctl in the disposable container; real host services are untouched.
printf '#!/bin/sh\nexec "$@"\n' >"$root/bin/sudo"
printf '#!/bin/sh\nif [ "$1" = is-active ]; then exit 0; fi\nexit 0\n' >"$root/bin/systemctl"
chmod +x "$root/bin/systemctl"
assert_partial
printf '#!/bin/sh\nif [ "$1" = is-active ]; then exit 3; fi\nexit 0\n' >"$root/bin/systemctl"
/bin/sh "$uninstaller" --complete >"$root/out" 2>"$root/err"
grep -q 'helper cleanup complete' "$root/out"
for path in "$helper" "$policy" "$unit" "$socket"; do
    [ ! -e "$path" ]
done
# Socket-only residue must not be mistaken for clean uninstall.
touch "$socket"
/bin/sh "$uninstaller" --complete >"$root/out" 2>"$root/err"
[ ! -e "$socket" ]
# Retry after successful cleanup remains idempotent.
/bin/sh "$uninstaller" --complete >"$root/out" 2>"$root/err"
grep -q 'helper cleanup complete' "$root/out"
echo 'LINUX_COMPLETE_UNINSTALL_SMOKE=PASS'
