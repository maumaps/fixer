#!/bin/sh
set -eu

if [ $# -ne 1 ]; then
    echo "usage: $0 host" >&2
    exit 1
fi

HOST=$1
POST_UPGRADE_SYNC=${FIXER_POST_UPGRADE_SYNC:-0}

ssh "$HOST" \
    "sudo -n env FIXER_POST_UPGRADE_SYNC='$POST_UPGRADE_SYNC' /bin/sh -s" <<'EOF'
set -eu

export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y -o Dpkg::Options::=--force-confold fixer
systemctl enable --now fixer.service

# The package restarts the daemon, which starts its own collection cycle at
# once and holds the database while it runs. A second collector here only
# races it for the SQLite lock, so check instead that the new daemon stays up.
started=$(systemctl show -p ExecMainStartTimestampMonotonic --value fixer.service)
sleep 20
if [ "$(systemctl is-active fixer.service)" != active ] ||
    [ "$(systemctl show -p ExecMainStartTimestampMonotonic --value fixer.service)" != "$started" ]; then
    echo "fixer.service did not stay up after the upgrade" >&2
    journalctl -u fixer.service -n 30 --no-pager >&2
    exit 1
fi

if [ "$FIXER_POST_UPGRADE_SYNC" = "1" ]; then
    /usr/bin/fixer --config /etc/fixer/fixer.toml sync >/dev/null || true
fi

echo
/usr/bin/fixer --config /etc/fixer/fixer.toml participation
echo
/usr/bin/fixer --config /etc/fixer/fixer.toml status
echo
dpkg-query -W fixer
echo
systemctl --no-pager --full --lines=20 status fixer.service
EOF
