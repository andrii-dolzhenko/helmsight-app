#!/usr/bin/env bash
# Shared offline launcher. The synthetic workload is the only approved caller.
set -euo pipefail
base=$1
mode=$2
role=$3
[[ "$base" =~ ^/run/helmsight-canary-[a-f0-9]{24}/work/(boundary|cpu|memory|pids|deadline|failed|client-loss|sigterm|hosted-cancel)$ ]] || exit 2
[[ "$role" == peer || "$role" == worker ]] || exit 2
[[ "$mode" == "${base##*/}" ]] || exit 2
jail=$base/$role-root
mount -t tmpfs -o size=16m,nosuid,nodev,mode=0755 tmpfs "$jail"
mkdir "$jail"/{usr,dev,etc,input,proc,work}
for path in bin sbin lib lib64; do
  ln -s "usr/$path" "$jail/$path"
done
bind_readonly() {
  mount --bind "$1" "$2"
  mount -o remount,bind,ro,nosuid,nodev "$2"
}
bind_readonly /usr "$jail/usr"
bind_readonly "$base/input" "$jail/input"
for dev in null zero random urandom; do
  touch "$jail/dev/$dev"
  mount --bind "/dev/$dev" "$jail/dev/$dev"
  mount -o remount,bind,ro,nosuid,noexec "$jail/dev/$dev"
done
printf '%s\n' 'ci:x:65534:65534:synthetic:/work:/bin/sh' > "$jail/etc/passwd"
printf '%s\n' 'ci:x:65534:' > "$jail/etc/group"
mount -t proc -o ro,nosuid,nodev,noexec proc "$jail/proc"
mount -t tmpfs -o size=2g,nr_inodes=200000,nosuid,nodev,uid=65534,gid=65534,mode=0700 tmpfs "$jail/work"
mount -o remount,ro,nosuid,nodev "$jail"
ip link set lo up
if [[ "$role" == peer ]]; then
  ip -4 addr add 192.0.2.23/32 dev lo
  ip -6 addr add 2001:db8::23/128 dev lo nodad
fi
# Only a dummy credential ever occupies the synthetic inherited descriptor.
exec 9<"$base/host-only/credential"
cd /
exec chroot "$jail" /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups \
  --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
  /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/work TMPDIR=/work LANG=C.UTF-8 \
  /usr/bin/python3 -IB /input/seal.py /input/worker.py "$mode" "$role" "$base"
