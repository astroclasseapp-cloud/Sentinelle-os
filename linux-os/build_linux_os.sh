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

# Bureau Windows 11, Wine (.exe), navigateur, lecteur média, outils. Étape incrémentale (marqueur .extras-ok).
EXTRA_PKGS="xserver-xorg-video-fbdev xserver-xorg-video-vesa openbox dbus dbus-x11 python3-dbus python3-gi python3-pil python3-pil.imagetk wmctrl xdotool x11-utils stalonetray
 imagemagick epiphany-browser mpv alsa-utils fonts-noto-core fonts-noto-color-emoji fonts-liberation2 gnupg wget curl git
 picom zathura zathura-pdf-poppler build-essential gdb xdg-utils libnotify-bin wine64 winetricks cabextract p7zip-full unzip zip file pciutils usbutils"
[ "${INCLUDE_OFFICE:-1}" = 1 ] && EXTRA_PKGS="xserver-xorg-video-fbdev xserver-xorg-video-vesa $EXTRA_PKGS libreoffice-writer libreoffice-calc libreoffice-impress"
if [ ! -f rootfs/.extras-ok ]; then
    cp /etc/resolv.conf rootfs/etc/resolv.conf
    mount -t proc proc rootfs/proc; mount --bind /dev rootfs/dev
    echo 'deb http://archive.ubuntu.com/ubuntu noble main universe' > rootfs/etc/apt/sources.list
    echo 'deb http://archive.ubuntu.com/ubuntu noble-updates main universe' >> rootfs/etc/apt/sources.list
    chroot rootfs dpkg --add-architecture i386 || true
    chroot rootfs apt-get update -qq
    # shellcheck disable=SC2086
    chroot rootfs env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $EXTRA_PKGS \
        || echo "ATTENTION : certains paquets n'ont pas pu être installés (voir ci-dessus)"
    chroot rootfs env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends wine32:i386 \
        || echo "ATTENTION : wine32 (programmes Windows 32 bits) indisponible"
    # VSCodium : dépôt officiel (téléchargé au moment de la construction ; non testé dans l'environnement de développement)
    chroot rootfs sh -c 'wget -qO- https://gitlab.com/paulcarroty/vscodium-deb-rpm-repo/-/raw/master/pub.gpg | gpg --dearmor > /usr/share/keyrings/vscodium.gpg \
        && echo "deb [signed-by=/usr/share/keyrings/vscodium.gpg] https://download.vscodium.com/debs vscodium main" > /etc/apt/sources.list.d/vscodium.list \
        && apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq codium' \
        || echo "ATTENTION : VSCodium n'a pas pu être installé (réseau bloqué ?). Le bureau utilisera le Bloc-notes à la place."
    umount rootfs/dev rootfs/proc || true
    touch rootfs/.extras-ok
fi
make -C linux modules_install INSTALL_MOD_PATH="$WORK/rootfs" INSTALL_MOD_STRIP=1 DEPMOD=/bin/true
rm -f "rootfs/lib/modules/$KREL/build"
chroot rootfs depmod -a "$KREL"

echo "==> 3/5 Sentinelle OS et configuration"
mkdir -p rootfs/opt/sentinelle rootfs/etc/X11/xorg.conf.d rootfs/var/log
(cd "$APP" && tar --exclude=__pycache__ --exclude='*.pyc' -cf - *.py sos sectools) | tar -xf - -C rootfs/opt/sentinelle
(cd "$APP" && tar --exclude=__pycache__ --exclude='*.pyc' -cf - winos) | tar -xf - -C rootfs/opt/sentinelle
cp -r "$HERE/overlay/." rootfs/
# Init (PID 1) écrit en C, compilé ici
gcc -O2 -Wall -Wextra -o rootfs/usr/sbin/sentinelle-init "$HERE/src/sentinelle_init.c"
# Composants natifs : plantages (C), surveillant (C++), lecture du processeur (assembleur x86-64)
mkdir -p rootfs/usr/lib/sentinelle
gcc -O2 -Wall -Wextra -o rootfs/usr/lib/sentinelle/crash "$HERE/src/sentinelle_crash.c"
g++ -std=c++17 -O2 -Wall -Wextra -o rootfs/usr/lib/sentinelle/watchd "$HERE/src/sentinelle_watchd.cpp"
gcc -nostdlib -static -o rootfs/usr/lib/sentinelle/cpuinfo "$HERE/src/cpuinfo.S"
gcc -O2 -Wall -Wextra -o rootfs/usr/lib/sentinelle/sentinelle-sum "$HERE/src/sentinelle_sum.c" "$HERE/src/sentinelle_hash.S"
chmod +x rootfs/opt/sentinelle/crashscreen
chmod +x rootfs/opt/sentinelle/start-session rootfs/opt/sentinelle/session rootfs/usr/lib/sentinelle/network-up rootfs/usr/sbin/sentinelle-init
# Lanceurs vers VSCodium / navigateur / lecteur (avec repli géré par winos.catalog)
for pair in "sentinelle-code:codium --no-sandbox --user-data-dir=/root/.config/VSCodium" "sentinelle-browser:epiphany-browser --profile=/root/.config/epiphany" "sentinelle-media:mpv --force-window=yes"; do
    name="${pair%%:*}"; cmd="${pair#*:}"
    printf '#!/bin/sh\nexec %s "$@"\n' "$cmd" > "rootfs/usr/local/bin/$name"; chmod +x "rootfs/usr/local/bin/$name"
done
# .exe -> Wine (association de fichiers) et configuration des mises à jour
mkdir -p rootfs/usr/share/applications rootfs/etc/sentinelle
printf '[Desktop Entry]\nType=Application\nName=Programme Windows (Wine)\nExec=wine start /unix %%f\nMimeType=application/x-ms-dos-executable;application/x-msi;application/x-ms-shortcut;\nNoDisplay=true\n' > rootfs/usr/share/applications/wine-sentinelle.desktop
echo '{"repo": "astroclasseapp-cloud/Sentinelle-os"}' > rootfs/etc/sentinelle/update.json
echo "${RELEASE_VERSION:-1.3}" > rootfs/etc/sentinelle-release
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
gcc -O2 -Wall -Wextra -static -o initrd/bin/sn-splash "$HERE/src/sentinelle_splash.c" -lm
mksquashfs rootfs iso/sentinelle/system.squashfs -comp xz -Xbcj x86 -b 1M -noappend -quiet
cp rootfs/usr/bin/busybox initrd/bin/busybox
cp "$HERE/initramfs/init" initrd/init; chmod +x initrd/init initrd/bin/busybox
(cd initrd && find . | cpio -o -H newc --quiet | gzip -9) > iso/boot/initrd.gz
cp linux/arch/x86/boot/bzImage iso/boot/vmlinuz

echo "==> 5/5 ISO bootable (BIOS + UEFI)"
cat > iso/boot/grub/grub.cfg <<'GRUB'
# Menu texte uniquement : fonctionne sur toutes les cartes graphiques / machines virtuelles
set timeout=8
set default=0
set menu_color_normal=white/black
set menu_color_highlight=black/light-cyan
echo "Sentinelle OS - choisis un mode de demarrage (fleches + Entree)"
menuentry "Sentinelle OS  (recommande : mode compatible)" {
    echo "[1/3] Chargement du noyau Linux..."
    linux /boot/vmlinuz nomodeset vga=791 loglevel=3 console=tty0 vt.global_cursor_default=0
    echo "[2/3] Chargement du disque initial (quelques secondes)..."
    initrd /boot/initrd.gz
    echo "[3/3] Demarrage de Sentinelle OS..."
}
menuentry "Sentinelle OS  (mode texte : messages du noyau visibles)" {
    echo "Chargement..."
    linux /boot/vmlinuz nomodeset vga=normal loglevel=7 console=tty0
    initrd /boot/initrd.gz
}
menuentry "Sentinelle OS  (mode sur : sans ACPI/APIC, ordinateur ancien ou VM capricieuse)" {
    echo "Chargement..."
    linux /boot/vmlinuz nomodeset vga=791 loglevel=7 console=tty0 acpi=off noapic nolapic nokaslr iommu=off clocksource=pit
    initrd /boot/initrd.gz
}
menuentry "Sentinelle OS  (graphique accelere : pilotes DRM)" {
    echo "Chargement..."
    linux /boot/vmlinuz loglevel=3 console=tty0
    initrd /boot/initrd.gz
}
menuentry "Sentinelle OS  (auto-diagnostic puis extinction)" {
    linux /boot/vmlinuz nomodeset vga=791 loglevel=3 console=tty0 console=ttyS0 sentinelle.selftest
    initrd /boot/initrd.gz
}
GRUB
grub-mkrescue -o "$OUT" iso -volid SENTINELLE
sha256sum "$OUT" | tee "$OUT.sha256"
# fichiers de publication : l'ISO (nouvelle installation) et system.squashfs (mise à jour en place), avec leurs sommes SHA-256
cp iso/sentinelle/system.squashfs "$HERE/system.squashfs"
(cd "$HERE" && sha256sum "$(basename "$OUT")" system.squashfs > SHA256SUMS && cat SHA256SUMS)
echo "Terminé : $OUT"
