#!/bin/sh
set -eu

mkdir -p /out /guest/bin /guest/dev /guest/etc /guest/proc /guest/sys \
    /guest/var/lib /guest/fixture-data /guest/opt/access-lab
install -m 0755 /build/init /guest/init
install -m 0755 /bin/busybox /guest/bin/busybox
ln -s busybox /guest/bin/sh
printf 'root:x:0:0:root:/root:/bin/sh\nregistrar:x:1001:1001:registrar:/nonexistent:/bin/sh\n' > /guest/etc/passwd
printf 'root:x:0:\nregistrar:x:1001:\n' > /guest/etc/group
printf 'ST-3.1e\n' > /guest/fixture-data/stage31e
chmod 0444 /guest/fixture-data/stage31e

cp --parents /usr/bin/python3.11 /guest
cp --parents -r /usr/lib/python3.11 /guest
ln -s python3.11 /guest/usr/bin/python3
{
    ldd /usr/bin/python3.11
    find /usr/lib/python3.11/lib-dynload -type f -name '*.so' -exec ldd {} +
} | awk '/=> \// { print $3 } $1 ~ /^\// && $2 ~ /^\(/ { print $1 }' | sort -u > /tmp/guest-libs
while IFS= read -r library; do
    cp --parents "$library" /guest
done < /tmp/guest-libs

set -- /kernel/lib/modules/*
abi=${1##*/}
cp "/kernel/boot/vmlinuz-$abi" /out/kernel
depmod -b /kernel "$abi"
for driver in virtio_mmio virtio_blk ext4; do
    modprobe -d /kernel -S "$abi" --show-depends "$driver"
done > /tmp/driver-dependencies
awk '$1 == "insmod" && !seen[$2]++ { print $2 }' /tmp/driver-dependencies > /tmp/guest-modules
mkdir /guest/modules
while IFS= read -r module; do
    name=${module##*/}
    cp "$module" "/guest/modules/$name"
    printf '%s\n' "/modules/$name"
done < /tmp/guest-modules > /guest/modules/load-order

cd /guest
find . -print0 | cpio --null -o -H newc --owner 0:0 > /out/initramfs.cpio
