#!/bin/bash
# Sentinelle OS (Linux) — fabrique l'image ISO bootable.
#   1. noyau Linux : compilé depuis le code source officiel (github.com/torvalds/linux)
#   2. système autour (programmes de base, Python/Tk, affichage X) : paquets Ubuntu 24.04 via debootstrap
#   3. Sentinelle OS + outils de cybersécurité, initramfs, ISO (GRUB)
# À lancer en root, sur Ubuntu/Debian (PC, machine virtuelle, ou GitHub Actions). ~45 min, ~15 Go disque.
set -euo pipefail

KERNEL_TAG="${KERNEL_TAG:-v6.12}"
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="$(cd "$HERE/.." && pwd)"
WORK="${WORK:-/tmp/sentinelle-build}"
OUT="${OUT:-$HERE/sentinelle-os.iso}"
[ "$(id -u)" = 0 ] || { echo "Lance ce script en root (sudo)."; exit 1; }

echo "==> Outils nécessaires"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq git build-essential flex bison bc libssl-dev libelf-dev libncurses-dev dwarves \
    debootstrap squashfs-tools xorriso grub-pc-bin grub-efi-amd64-bin mtools cpio kmod gzip xz-utils

mkdir -p "$WORK"; cd "$WORK"

echo "==> 1/5 Noyau Linux $KERNEL_TAG depuis GitHub"
[ -d linux ] || git clone --depth 1 --branch "$KERNEL_TAG" https://github.com/torvalds/linux linux
cp "$HERE/kernel.config" linux/.config
make -C linux olddefconfig
make -C linux -j"$(nproc)" bzImage modules
KREL="$(make -s -C linux kernelrelease)"

echo "==> 2/5 Système de base (debootstrap, Ubuntu noble)"
if [ ! -f rootfs/.base-ok ]; then
    rm -rf rootfs
    debootstrap --variant=minbase \
        --include=python3,python3-tk,xserver-xorg-core,xserver-xorg-input-libinput,xinit,x11-xserver-utils,fonts-dejavu-core,nftables,iproute2,udev,kmod,procps,busybox-static,util-linux,less,nano,ca-certificates \
        noble rootfs http://archive.ubuntu.com/ubuntu
    touch rootfs/.base-ok
fi
make -C linux modules_install INSTALL_MOD_PATH="$WORK/rootfs" INSTALL_MOD_STRIP=1 DEPMOD=/bin/true
rm -f "rootfs/lib/modules/$KREL/build"
chroot rootfs depmod -a "$KREL"

echo "==> 3/5 Sentinelle OS et configuration"
mkdir -p rootfs/opt/sentinelle rootfs/etc/X11/xorg.conf.d rootfs/var/log
(cd "$APP" && tar --exclude=__pycache__ --exclude='*.pyc' -cf - *.py sos sectools) | tar -xf - -C rootfs/opt/sentinelle
cp "$HERE/overlay/opt/sentinelle/start-session" rootfs/opt/sentinelle/start-session
cp "$HERE/overlay/sbin/sentinelle-init" rootfs/usr/sbin/sentinelle-init
chmod +x rootfs/opt/sentinelle/start-session rootfs/usr/sbin/sentinelle-init
cat > rootfs/etc/X11/xorg.conf.d/00-keyboard.conf <<'XKB'
Section "InputClass"
    Identifier "clavier"
    MatchIsKeyboard "on"
    Option "XkbLayout" "fr"
EndSection
XKB
echo sentinelle > rootfs/etc/hostname
chroot rootfs python3 -m compileall -q /opt/sentinelle || true
chroot rootfs apt-get clean
find rootfs/usr/share/doc rootfs/usr/share/man rootfs/usr/share/info rootfs/var/lib/apt/lists rootfs/var/cache -type f -delete 2>/dev/null || true

echo "==> 4/5 Image système compressée + initramfs"
rm -rf iso initrd
mkdir -p iso/boot/grub iso/sentinelle initrd/bin initrd/dev initrd/proc initrd/sys initrd/media initrd/newroot
mksquashfs rootfs iso/sentinelle/system.squashfs -comp xz -Xbcj x86 -b 1M -noappend -quiet
cp rootfs/usr/bin/busybox initrd/bin/busybox
cp "$HERE/initramfs/init" initrd/init; chmod +x initrd/init initrd/bin/busybox
(cd initrd && find . | cpio -o -H newc --quiet | gzip -9) > iso/boot/initrd.gz
cp linux/arch/x86/boot/bzImage iso/boot/vmlinuz

echo "==> 5/5 ISO bootable (BIOS + UEFI)"
cat > iso/boot/grub/grub.cfg <<'GRUB'
set timeout=3
set default=0
menuentry "Sentinelle OS" {
    linux /boot/vmlinuz quiet loglevel=3 console=tty0
    initrd /boot/initrd.gz
}
menuentry "Sentinelle OS (diagnostic : messages du noyau)" {
    linux /boot/vmlinuz loglevel=7 console=tty0 console=ttyS0
    initrd /boot/initrd.gz
}
menuentry "Sentinelle OS (auto-diagnostic puis extinction)" {
    linux /boot/vmlinuz loglevel=3 console=tty0 console=ttyS0 sentinelle.selftest
    initrd /boot/initrd.gz
}
GRUB
grub-mkrescue -o "$OUT" iso -volid SENTINELLE
sha256sum "$OUT" | tee "$OUT.sha256"
echo "Terminé : $OUT"
