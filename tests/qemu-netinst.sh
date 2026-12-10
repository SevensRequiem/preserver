#!/usr/bin/env bash
# Boots a Fedora netinst in QEMU against an image of a preserver drive, to check by hand what
# the kit's fakes cannot: that anaconda reads the drive's repo from an exFAT or NTFS filesystem
# (inst.repo=hd:UUID=...), that the kickstart from make-ks.sh loads from it, and that the updates
# repo (repo --baseurl=hd:...) is used. Never run in CI: it needs KVM, OVMF and a drive image of
# tens of GB, and a person watching the installer.
#
# Make the drive image once (udisksctl needs a desktop session for polkit; no sudo):
#   truncate -s 80G drive.img
#   mkfs.exfat -L preserver drive.img          (or: mkfs.ntfs -F -Q -L preserver drive.img)
#   udisksctl loop-setup -f drive.img          (prints /dev/loopN)
#   udisksctl mount -b /dev/loopN              (prints the mount point, M below)
#   mkdir -p M/preserver/public M/preserver/kit
#   cp -R <real drive>/preserver/public/repo-fedora M/preserver/public/   (release and updates
#     trees of one Fedora release and arch are enough; cp -R keeps going where rsync -a would
#     stop on owners exFAT cannot keep)
#   cp -R <real drive>/preserver/kit/. M/preserver/kit/
#   sh M/preserver/kit/scripts/make-ks.sh       (writes M/preserver/kit-extra/ks-<UUID>.cfg)
#   udisksctl unmount -b /dev/loopN && udisksctl loop-delete -b /dev/loopN
#
# Then: bash tests/qemu-netinst.sh drive.img Fedora-Everything-netinst-x86_64-45-1.1.iso
#
# What to check, once per filesystem (exFAT, NTFS):
#   1. The installer starts without asking for a source: Installation Source reads "Local media"
#      / the hard drive, not a network mirror. A wrong UUID or path stops it at the source.
#   2. Software Selection is preset to Minimal Install (the kickstart's %packages loaded).
#   3. Nothing about disks is preset: Installation Destination waits for you (the kickstart has
#      no clearpart, autopart or zerombr). Install to the blank target disk.
#   4. During the install, Ctrl+Alt+F2 then: grep -c preserver-updates /tmp/packaging.log
#      is non-zero, and after the install: chroot /mnt/sysimage rpm -q kernel shows the updates
#      repo's kernel, not the release's (only when the drive's updates tree has a newer one).
#   5. The installed system boots from the target disk with the drive image detached.
# A drive image the guest writes to would no longer match its SHA256SUMS: it is attached
# read-only, as anaconda needs nothing more.
set -euo pipefail

die() { echo "$*" >&2; exit 1; }
[ $# -eq 2 ] || die "usage: bash $0 DRIVE-IMAGE NETINST-ISO"
img=$1 iso=$2
[ -f "$img" ] || [ -b "$img" ] || die "$img is not a file or block device"
[ -f "$iso" ] || die "$iso is not a file"
# QEMU reads a comma in -drive file= as the next option.
case $img$iso$HOME${XDG_CACHE_HOME:-} in *,*) die "a path holds a comma, which QEMU's -drive cannot take" ;; esac
for c in qemu-system-x86_64 qemu-img blkid bsdtar; do
	command -v "$c" >/dev/null || die "$c is needed (dnf install qemu-system-x86 qemu-img util-linux bsdtar)"
done
ovmf=
for f in /usr/share/edk2/ovmf/OVMF_CODE.fd /usr/share/OVMF/OVMF_CODE.fd /usr/share/edk2/x64/OVMF_CODE.fd; do
	if [ -f "$f" ]; then ovmf=$f; break; fi
done
[ -n "$ovmf" ] || die "no OVMF firmware found (dnf install edk2-ovmf)"

uuid=$(blkid -p -o value -s UUID -- "$img") || die "blkid finds no filesystem in $img"
fstype=$(blkid -p -o value -s TYPE -- "$img")
label=$(blkid -p -o value -s LABEL -- "$iso") || die "blkid finds no volume label in $iso"
[[ $uuid =~ ^[A-Za-z0-9-]+$ ]] || die "unexpected UUID '$uuid'"
[[ $label =~ ^[A-Za-z0-9_.-]+$ ]] || die "unexpected ISO label '$label'"
case $fstype in
exfat | ntfs) ;;
*) echo "note: $img holds $fstype, not exfat or ntfs; the check is meant for those" >&2 ;;
esac

# Scratch space on disk, not in /tmp: the target disk grows to several GB.
work=${XDG_CACHE_HOME:-$HOME/.cache}/preserver/qemu-netinst
mkdir -p -- "$work"
bsdtar -x -f "$iso" -C "$work" images/pxeboot/vmlinuz images/pxeboot/initrd.img ||
	die "$iso has no images/pxeboot/{vmlinuz,initrd.img}"
chmod u+w -- "$work/images/pxeboot/vmlinuz" "$work/images/pxeboot/initrd.img"
rm -f -- "$work/target.qcow2"
qemu-img create -q -f qcow2 -- "$work/target.qcow2" 20G
cp -- "$ovmf" "$work/OVMF_CODE.fd"
vars=${ovmf%_CODE.fd}_VARS.fd
[ -f "$vars" ] || die "no $vars beside the OVMF firmware"
cp -- "$vars" "$work/OVMF_VARS.fd"

ks=/preserver/kit-extra/ks-$uuid.cfg
args="inst.stage2=hd:LABEL=$label inst.repo=hd:UUID=$uuid:/preserver/public/repo-fedora/fedora/releases"
# .discinfo's second line names the release ("45" or "Fedora 45").
ver=$(bsdtar -x -O -f "$iso" .discinfo 2>/dev/null | sed -n 2p | tr -cd '0-9') || :
[ -n "$ver" ] || die "cannot read the release from $iso's .discinfo"
args="$args/$ver/Everything/x86_64/os inst.ks=hd:UUID=$uuid:$ks"
echo "Drive image: $img ($fstype, UUID=$uuid)"
echo "Booting with: $args"

# The guest gets no route out (restrict=on), so every package must come from the drive.
accel=tcg
[ -w /dev/kvm ] && accel=kvm
qemu-system-x86_64 -machine q35 -accel "$accel" -m 4096 -smp 2 \
	-drive "if=pflash,format=raw,readonly=on,file=$work/OVMF_CODE.fd" \
	-drive "if=pflash,format=raw,file=$work/OVMF_VARS.fd" \
	-kernel "$work/images/pxeboot/vmlinuz" -initrd "$work/images/pxeboot/initrd.img" -append "$args" \
	-drive "if=none,id=iso,media=cdrom,readonly=on,format=raw,file=$iso" -device ide-cd,drive=iso \
	-drive "if=none,id=drive,readonly=on,format=raw,file=$img" -device usb-ehci -device usb-storage,drive=drive \
	-drive "if=virtio,format=qcow2,file=$work/target.qcow2" \
	-nic user,model=virtio-net-pci,restrict=on
echo "The target disk is $work/target.qcow2; delete $work when done."
