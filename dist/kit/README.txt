preserver recovery kit
======================

Run the scripts with sh, never directly: the drive may not allow running programs.

  sh kit/scripts/restore.sh FILE DEST           restore one backup (Linux)
  sh kit/scripts/restore-github.sh DIR DEST     restore every GitHub repo (Linux)
  sh kit/scripts/install-preserver.sh           install preserver (Linux)
  sh kit/scripts/offline-dnf.sh [--remove]      install Fedora packages from the drive
  sh kit/scripts/make-ks.sh                     install Fedora on another machine from the drive
  sh kit/scripts/ventoy-stick.sh /dev/sdX       make a bootable Ventoy stick (erases the stick)
  sh kit/scripts/build-live.sh                  build a Fedora live ISO from the drive
  sh kit/scripts/rebuild-srpm.sh NAME           rebuild a Fedora package from the drive's sources
  sh kit/scripts/recipes/go.sh                  install Go from the drive (also zig, node, rust,
                                                gcc, musl: see "Toolchains from the drive")
  kit\scripts\restore.bat FILE DEST             restore one backup (Windows)

Run them from the drive's preserver/ directory, or give the full path to the script. On a copy
made to a FAT or exFAT drive the kit is one file, kit.tar: extract it first with
"tar -xf kit.tar" (Linux, or Windows 10 and later) in the drive's preserver/ directory and use
the kit/ directory it makes. The scripts that read the drive's repos or toolchains refuse to run
from a kit anywhere else.

Every program the scripts use, and each script itself, is first copied into a private directory
under ~/.cache/preserver (Windows: %LOCALAPPDATA%\preserver), checked against SHA256SUMS there,
and run from that copy. SHA256SUMS is copied there too when the script starts, and every later
check reads that copy, so a change to the drive while a script waits for you (a password prompt,
a question) cannot change the script or the files it checked. The same goes for the SHA256SUMS
of the ISOs and toolchains on the drive, and for the kit that ventoy-stick.sh and build-live.sh
copy onto a stick or into an image. The directory is removed when the script ends.


What is in the kit
------------------

  README.txt       this file
  KIT.toml         when the kit was built, from what, and how each part was checked
  SHA256SUMS       the SHA-256 of every other file in the kit
  age/             age, the encryption tool the backups use: Linux (amd64, arm64) and Windows
                   (amd64) builds and the source, each with its Sigsum proof (.proof)
  age/sigsum/      trust-policy (the Sigsum logs and witnesses trusted) and the age release
                   signing keys (age-sigsum-key.pub)
  preserver/release/
                   preserver release binaries for Linux and Windows, the desktop window
                   (preserver-gui-*), preserver-install.tar.gz (the installer), the release's
                   SHA256SUMS and its ML-DSA-65 signature SHA256SUMS.mldsa65
  preserver/host/  the preserver that built this kit, compiled on that machine
  offline/keys/fedora.gpg
                   the Fedora package signing keys, as compiled into that preserver
  scripts/         the scripts above; common.sh holds what they share
  scripts/recipes/ one toolchain recipe per source of the toolchains set; lib.sh holds what
                   they share

The kit is rebuilt from scratch whenever its inputs change. Put your own files in kit-extra/,
next to this kit folder: preserver never changes or deletes anything in it and copies it along
with the kit. A kit folder that holds anything preserver did not write is moved whole into
kit-extra/, as kit-kept-<time>, the next time the kit is rebuilt.

A folder preserver/release is missing when no preserver release existed yet; KIT.toml says so
under "missing".


Restoring on Linux
------------------

Backups are encrypted to a key kept in identity.age, which is locked with the restore password.
preserver/github-repos-personal/identity.age is that file; the scripts find it from the
backup you name, the way preserver does.

One backup, a repository snapshot (.bundle.age) or a folder archive (.tar.zst.age):

  sh kit/scripts/restore.sh local-personal/FOLDER/2026-11/L0.tar.zst.age ~/restored

restore.sh uses the kit's preserver (the release build for this machine, else the host build)
and runs "preserver restore FILE DEST". A differential archive (D01.tar.zst.age and so on) is
applied over the L0.tar.zst.age next to it. Repository bundles need git.

If no preserver in the kit runs on the machine, restore.sh falls back to age (one on PATH, else
the kit's own) and unpacks the backup itself: git for a bundle, zstd and GNU tar for a folder
archive. Without preserver, files deleted since the month's full archive are not removed.

All GitHub repositories at once, newest snapshot of each, with age and git:

  sh kit/scripts/restore-github.sh github-repos-personal ~/repos

To install preserver itself (into ~/.local/bin, with its user services):

  sh kit/scripts/install-preserver.sh

Once preserver is installed, "preserver restore FILE DEST" does the same as restore.sh.


Installing Fedora packages without a network
--------------------------------------------

When the drive holds the Fedora mirror (public/repo-fedora) for the release this machine runs,

  sh kit/scripts/offline-dnf.sh

adds it to dnf as two repositories, preserver-offline (the release) and preserver-offline-updates,
in /etc/yum.repos.d/preserver-offline.repo, and copies offline/keys/fedora.gpg, once it matches
SHA256SUMS, to /etc/pki/rpm-gpg/preserver-offline-fedora.gpg. Writing those needs root: the script
asks once, through a password dialog on a desktop or sudo in a terminal. dnf leaves the
repositories alone unless asked for them:

  sudo dnf --repo='preserver-offline*' install PACKAGE
  sudo dnf --repo='preserver-offline*' upgrade

They work while the drive is mounted where it was when the script ran; run the script again if
it is mounted elsewhere. rpm checks every package's signature against the keys imported into its
own database. When a package is signed by a Fedora key not imported yet, dnf offers to import it
from the root-owned copy in /etc/pki/rpm-gpg, never from the drive, which anyone could have
rewritten since. The repository metadata itself carries no signature (Fedora does not sign it),
so the packages' signatures are what protect them. If this machine runs another Fedora release
than the drive holds, the script says which ones the drive has and changes nothing.

  sh kit/scripts/offline-dnf.sh --remove

deletes both files again. A key dnf already imported stays in rpm's database.


Installing Fedora from the drive
--------------------------------

  sh kit/scripts/make-ks.sh [--release N] [--arch ARCH] [--no-updates]

writes a kickstart, preserver/kit-extra/ks-<UUID>.cfg, and prints the two boot arguments that
point the Fedora netinst at it and at the drive's Fedora mirror (the newest release the drive
holds, for x86_64 unless --arch says otherwise). Boot the netinst with the drive plugged in, add
the arguments to the kernel line, and the installer takes every package from the drive: no
network needed. The kickstart names only the install source, the updates repository and a
minimal package set. It never chooses, wipes or partitions a disk: the installer asks for the
disk, the user and the language as usual. The drive is found by its filesystem UUID, so it must
be mounted as a whole filesystem, not from a subdirectory.


A bootable Ventoy stick
-----------------------

  sh kit/scripts/ventoy-stick.sh /dev/sdX [ISO-NAME ...]

installs Ventoy on the USB stick /dev/sdX, which ERASES everything on it, then copies ISOs from
the drive's public/isos set (by default the Fedora netinst; name others to copy those instead)
and this kit onto it. For the Fedora netinst it adds a kickstart (as make-ks.sh writes) and
ventoy/ventoy.json, so Ventoy offers the drive install at boot. Before anything is written:

  - the Ventoy release must be on the drive (public/isos/<version>/ventoy/) and match its
    SHA256SUMS; the script never downloads it;
  - the disk this drive is on, the disk the running system is on, and any disk in use are
    refused: a mounted filesystem, an open LUKS, LVM or RAID device on it, a member of a mounted
    multi-device btrfs, a ZFS pool member;
  - the script says that it runs Ventoy2Disk.sh, a third-party script, as root, and you type the
    disk's model and size exactly as shown.

Root is asked for once (a password dialog on a desktop, sudo in a terminal), only to run
Ventoy2Disk.sh -I (which also replaces a Ventoy already on the stick, so an interrupted run can
simply be repeated). Before it runs, the disk must still be the one you confirmed: a different
disk plugged in under the same name while the password prompt waited is refused, and the disk is
held open until Ventoy2Disk.sh ends, so no other disk can take its name. The model and size you
typed also answer Ventoy2Disk.sh's own two questions, so it asks nothing more. The stick is
then mounted with udisksctl and filled as your user, and read back after a remount, so what is
checked is what the stick holds.

Ventoy is trusted only as far as the HTTPS connection to GitHub it was downloaded over and the
sha256.txt published beside it: Ventoy signs nothing. With Secure Boot on, Ventoy's boot loader
is not signed by Microsoft: the first boot shows a blue MOK manager screen; choose "Enroll key
from disk", pick the ENROLL_THIS_KEY_IN_MOKMANAGER.cer on the VTOYEFI partition, and reboot.


Building a live ISO
-------------------

  sh kit/scripts/build-live.sh

builds a Fedora live ISO for this machine's release and architecture from the drive's Fedora
mirror, without a network, with preserver (/usr/local/bin/preserver) and this kit
(/usr/local/share/preserver/kit) inside. It needs Fedora with the release the drive holds and
the packages lorax, lorax-lmc-novirt, pykickstart and createrepo_c; when one is missing the
script prints the dnf command (offline-dnf.sh can make the drive the source) and stops.

The installer checks no signatures and runs each package's install scripts as root on this
machine, so before it asks for root the script works out every package the image needs (dnf, from
the drive's repos only), copies them off the drive into its run folder under ~/.cache/preserver,
checks each copy against the Fedora keys in offline/keys/fedora.gpg and makes the checked copies a
repo of their own; the installer is pointed at that repo and nothing else. A package that is
unsigned or signed by another key stops the script there, before any password prompt. The copies
need room: the script adds up their sizes first and stops, with the number, when the run folder's
filesystem has less free. A package the installer still asks for that the checked repo does not
hold stops the build too: it never comes unchecked from the drive. The signatures prove Fedora
built a package, not that it is the newest one: a drive someone rolled back to older signed
packages still builds.

livemedia-creator runs as root, once, and takes a while; the ISO goes to
preserver/builds/live-<date>.iso. After the install every package in the image is checked once
more against its checked copy. builds/ is not copied to other drives.


Rebuilding a Fedora package
---------------------------

  sh kit/scripts/rebuild-srpm.sh NAME

rebuilds the Fedora package NAME (a package name, or the name of its source package) for this
machine's release from the drive's Fedora mirror, without a network. The mirror must hold the
release's source repository (releases/<N>/Everything/source/tree, which the public set
repo-fedora fetches); if it does not, the script says so and stops. The source rpm must be signed
by a key in offline/keys/fedora.gpg. The packages go to ~/rpmbuild/preserver/NAME.

With mock installed, the package is built in a mock chroot whose only repositories are the
drive's, with signature checks on. mock runs only for members of the mock group, and members
can get root through it; if you are not one, the script asks whether to add you (one password
prompt), after which you log in again and rerun it. Without mock, or if you say no, it installs
the build dependencies from the drive with dnf builddep (one password prompt) and runs
rpmbuild --rebuild as you. mock or rpm-build itself can come from the drive:

  sudo dnf --repo='preserver-offline*' install mock      (after sh kit/scripts/offline-dnf.sh)


Toolchains from the drive
-------------------------

When the drive holds the public set toolchains, one recipe per toolchain installs it for your
user, never as root:

  sh kit/scripts/recipes/go.sh [--prefix DIR] [--no-canary]
  sh kit/scripts/recipes/rust.sh [--prefix DIR]
  sh kit/scripts/recipes/zig.sh [--prefix DIR]
  sh kit/scripts/recipes/node.sh [--prefix DIR]
  sh kit/scripts/recipes/gcc.sh [--prefix DIR]
  sh kit/scripts/recipes/musl.sh [--prefix DIR]

Each runs only from the kit in the drive's preserver/ directory and takes the version named in
the newest public/toolchains/<date>/SET.toml beside it, checks the file
against that version's SHA256SUMS, installs into ~/.local/opt/NAME-VERSION (or DIR), and prints
the line that puts it on PATH. The install appears only once complete, and a rerun leaves it as
it is. Go, Zig and Node (on x86_64) come from their binary tarballs, Rust from its dist tarball's
install.sh; GCC, musl and Node on other machines are built from source, which needs a compiler,
make, and for GCC the GMP, MPFR and MPC development files (gmp-devel mpfr-devel libmpc-devel on
Fedora). A recipe whose toolchain the set does not hold says so and stops.

SHA256SUMS on the drive shows a file is undamaged, not that nobody rewrote the drive. Most of the
set's files have their upstream signature beside them (.sig, .asc, .minisig, SHASUMS256.txt.asc)
for a check by hand with gpg or minisign; Go's tarballs carry none.

After installing Go, go.sh builds age from age/age-v*-source.tar.gz with it, offline, and sends a
message through the result: a check that the toolchain works without a network. --no-canary
skips it.


Restoring on Windows
--------------------

  kit\scripts\restore.bat D:\preserver\local-personal\FOLDER\2026-11\L0.tar.zst.age C:\restored

restore.bat runs the kit's preserver-x86_64-pc-windows-msvc.exe (else a host build) with
"restore FILE DEST". If none runs, it unpacks the kit's age for Windows with PowerShell and
decrypts FILE into DEST; then use "git clone" on a .bundle, or a tar with zstd support on a
.tar.zst. To install preserver on Windows, extract preserver-install.tar.gz from
preserver\release next to the binaries and run install.bat there.


How the kit is trusted
----------------------

Nothing enters the kit until preserver has verified it:

  age          the GitHub release digest, and a Sigsum proof: the release file's hash is logged
               in a public transparency log, signed by the age developers' keys
               (age-sigsum-key.pub), and cosigned by witnesses under the policy in
               trust-policy. Both the policy and the keys are compiled into preserver.
  preserver    the release's SHA256SUMS must carry a valid ML-DSA-65 signature
  releases     (SHA256SUMS.mldsa65) under the release key compiled into preserver, and each
               file must match it.
  host build   compiled on the machine that built the kit; it is not a release and carries no
               signature.
  Fedora keys  compiled into the preserver that built the kit, never taken from the drive's
               mirror.

KIT.toml lists, per part, the version and how it was checked. SHA256SUMS protects the kit at
rest: the scripts check every program against it before running it, and you can check the whole
kit with

  cd kit && sha256sum -c SHA256SUMS

The Sigsum proofs can also be checked offline, without preserver, by sigsum-verify (from the
Sigsum project) with age/sigsum/age-sigsum-key.pub as the submitter keys, age/sigsum/trust-policy
as the policy, and each .proof next to its file; see sigsum-verify --help for its options.


Building age from source
------------------------

age/age-v*-source.tar.gz includes its dependencies (vendor/), so it builds without a network.
It needs Go 1.25 or newer; the archive's public/toolchains set may hold one, which
kit/scripts/recipes/go.sh installs (and builds age with as its check). Extract it, change
into the directory it makes, and run

  GOTOOLCHAIN=local go build -mod=vendor -trimpath -o . ./cmd/...
