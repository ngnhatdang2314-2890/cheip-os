#!/usr/bin/env python3
"""All-in-one patcher for Samsung Galaxy A50 (Exynos 9610, Linux 4.14) postmarketOS/CheipOS zip.
Applies in a single pass without creating intermediate zip files:
  1. Strip unsupported ext4 flags in chroot/bin/pmos_install
  2. Convert zstd initramfs to legacy lz4 (or decode existing legacy lz4)
  3. Patch init_functions.sh (bypass loop.max_part=0 via fdisk offset + losetup -o / --sizelimit)
  4. Patch init (force SELinux permissive before jump_init_2nd)
  5. Rebuild boot.img with updated SHA1 header

Usage: python3 patch-a50-all.py <pmos-samsung-a50.zip> [output.zip]
"""
import gzip
import hashlib
import io
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import lz4.block

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
LZ4_LEGACY_MAGIC = 0x184C2102
LZ4_LEGACY_CHUNK = 8 << 20

TARGET_INSTALLER = "chroot/bin/pmos_install"
OLD_EXT4 = "^metadata_csum,^huge_file"
NEW_EXT4 = "^metadata_csum,^huge_file,^64bit,^orphan_file,^metadata_csum_seed,^sparse_super2"

TARGET_FUNC = "init_functions.sh"
OLD_MODPROBE = b"modprobe loop 2>/dev/null || true"
NEW_MODPROBE = b"modprobe loop max_part=63 2>/dev/null || true"

OLD_ARGS = b'local losetup_args="--show -Pf --direct-io=on"'
NEW_ARGS = b'local losetup_args="--show -Pf"'

OLD_LOOP_START = b'if [ "$part_count" -eq 2 ]; then\n\t\t\t\techo "Mount subpartitions of $partition"'
OLD_LOOP_END = b'SUBPARTITION_LOOP=""\n\t\t\tfi'

NEW_LOOP = (
    b'if [ "$part_count" -eq 2 ]; then\n'
    b'\t\t\t\techo "Mount subpartitions of $partition (single loop0 + ram0 mode)"\n'
    b'\t\t\t\tSUBPARTITION_DEV="$partition"\n'
    b'\t\t\t\tp1_start=$(dd if="$partition" bs=1 skip=454 count=4 2>/dev/null | od -An -tu4 | tr -d " ")\n'
    b'\t\t\t\tp1_size=$(dd if="$partition" bs=1 skip=458 count=4 2>/dev/null | od -An -tu4 | tr -d " ")\n'
    b'\t\t\t\tp2_start=$(dd if="$partition" bs=1 skip=470 count=4 2>/dev/null | od -An -tu4 | tr -d " ")\n'
    b'\t\t\t\techo "MBR raw: p1_start=$p1_start p1_size=$p1_size p2_start=$p2_start"\n'
    b'\t\t\t\tif [ -n "$p2_start" ] && [ "$p2_start" -gt 0 ]; then\n'
    b'\t\t\t\t\tp2_off=$((p2_start * 512))\n'
    b'\t\t\t\t\tlosetup -d /dev/loop0 2>/dev/null || true\n'
    b'\t\t\t\t\tlosetup -o "$p2_off" /dev/loop0 "$partition"\n'
    b'\t\t\t\t\techo "Loop0 info: $(blkid /dev/loop0 2>&1)"\n'
    b'\t\t\t\t\tif blkid /dev/loop0 2>/dev/null | grep -qiE "pmOS_root|ext4"; then\n'
    b'\t\t\t\t\t\tdd if="$partition" of=/dev/ram0 bs=512 skip="$p1_start" count="$p1_size" 2>/dev/null || true\n'
    b'\t\t\t\t\t\tPMOS_BOOT="/dev/ram0"\n'
    b'\t\t\t\t\t\tPMOS_ROOT="/dev/loop0"\n'
    b'\t\t\t\t\t\tSUBPARTITION_LOOP="/dev/loop0"\n'
    b'\t\t\t\t\t\tbreak\n'
    b'\t\t\t\t\tfi\n'
    b'\t\t\t\tfi\n'
    b'\t\t\t\tfind_root_partition\n'
    b'\t\t\t\tif [ -n "$PMOS_ROOT" ]; then\n'
    b'\t\t\t\t\tSUBPARTITION_LOOP="/dev/loop0"\n'
    b'\t\t\t\t\tbreak\n'
    b'\t\t\t\tfi\n'
    b'\t\t\t\tlosetup -d /dev/loop0 2>/dev/null || true\n'
    b'\t\t\t\tSUBPARTITION_DEV=""\n'
    b'\t\t\tfi'
)

TARGET_INIT = "init"
OLD_JUMP = b"jump_init_2nd"
NEW_JUMP = (
    b"# Force SELinux permissive + force IP 172.16.42.1 on USB gadget\n"
    b"mkdir -p /sys/fs/selinux\n"
    b"mount -t selinuxfs selinuxfs /sys/fs/selinux 2>/dev/null || true\n"
    b"echo 0 > /sys/fs/selinux/enforce 2>/dev/null || true\n"
    b"for iface in ncm0 usb0 rndis0 eth0; do\n"
    b"    ip link set \"$iface\" up 2>/dev/null || true\n"
    b"    ip addr add 172.16.42.1/24 dev \"$iface\" 2>/dev/null || true\n"
    b"done\n"
    b"jump_init_2nd"
)


def unzstd(blob):
    if shutil.which("zstd"):
        return subprocess.run(["zstd", "-d", "-c"], input=blob, capture_output=True, check=True).stdout
    import zstandard
    return zstandard.ZstdDecompressor().stream_reader(io.BytesIO(blob)).read()


def lz4_legacy_decode(blob):
    if struct.unpack_from("<I", blob, 0)[0] != LZ4_LEGACY_MAGIC:
        return None
    pos, size = 4, len(blob) - 4
    out = []
    while size > 0:
        chunksize = struct.unpack_from("<I", blob, pos)[0]
        if chunksize == LZ4_LEGACY_MAGIC:
            pos += 4
            size -= 4
            continue
        pos += 4
        size -= 4
        chunk = blob[pos:pos + chunksize]
        out.append(lz4.block.decompress(chunk, uncompressed_size=LZ4_LEGACY_CHUNK))
        pos += chunksize
        size -= chunksize
    return b"".join(out)


def cpio_to_lz4_legacy(cpio):
    out = [struct.pack("<I", LZ4_LEGACY_MAGIC)]
    for i in range(0, len(cpio), LZ4_LEGACY_CHUNK):
        piece = cpio[i:i + LZ4_LEGACY_CHUNK]
        comp = lz4.block.compress(piece, store_size=False, mode="high_compression", compression=9)
        out += [struct.pack("<I", len(comp)), comp]
    return b"".join(out)


def parse_cpio_entries(data):
    entries = []
    pos = 0
    while True:
        magic = data[pos:pos + 6]
        if magic not in (b"070701", b"070702"):
            break
        header = data[pos:pos + 110]
        namesize = int(header[94:102], 16)
        filesize = int(header[54:62], 16)
        name_start = pos + 110
        name = data[name_start:name_start + namesize]
        name_end = name_start + namesize
        name_pad = (-name_end) % 4
        data_start = name_end + name_pad
        filedata = data[data_start:data_start + filesize]
        data_end = data_start + filesize
        data_pad = (-data_end) % 4
        entries.append([header, name, name_pad, filedata, data_pad])
        pos = data_end + data_pad
        if name.rstrip(b"\0") == b"TRAILER!!!":
            break
    return entries, data[pos:]


def patch_cpio_entries(data, replacements):
    entries, trailing = parse_cpio_entries(data)
    changed = []
    out = []
    for header, name, name_pad, filedata, data_pad in entries:
        plain_name = name.rstrip(b"\0").decode("utf-8", "replace")
        if plain_name in replacements:
            new_bytes = replacements[plain_name]
            new_header = bytearray(header)
            new_header[54:62] = f"{len(new_bytes):08X}".encode()
            new_data_pad = (-(110 + len(name) + name_pad + len(new_bytes))) % 4
            out += [bytes(new_header), name, b"\0" * name_pad, new_bytes, b"\0" * new_data_pad]
            changed.append(plain_name)
        else:
            out += [header, name, b"\0" * name_pad, filedata, b"\0" * data_pad]
    out.append(trailing)
    return b"".join(out), changed


def build_cpio_replacements(cpio):
    entries, _ = parse_cpio_entries(cpio)
    reps = {}
    for _h, name, _np, filedata, _dp in entries:
        fname = name.rstrip(b"\0").decode("utf-8", "replace")
        if fname == TARGET_FUNC:
            text = filedata
            if OLD_MODPROBE in text:
                text = text.replace(OLD_MODPROBE, NEW_MODPROBE)
            if OLD_ARGS in text:
                text = text.replace(OLD_ARGS, NEW_ARGS)
            s_i = text.find(OLD_LOOP_START)
            if s_i == -1:
                sys.exit("Lỗi: Không tìm thấy khối mount subpartitions trong init_functions.sh")
            e_i = text.find(OLD_LOOP_END, s_i)
            if e_i == -1:
                sys.exit("Lỗi: Không tìm thấy điểm kết thúc khối mount subpartitions")
            e_i += len(OLD_LOOP_END)
            text = text[:s_i] + NEW_LOOP + text[e_i:]
            reps[TARGET_FUNC] = text
        elif fname == TARGET_INIT:
            if OLD_JUMP not in filedata:
                sys.exit("Lỗi: Không tìm thấy jump_init_2nd trong init")
            reps[TARGET_INIT] = filedata.replace(OLD_JUMP, NEW_JUMP, 1)
    if len(reps) != 2:
        sys.exit("Lỗi: Thiếu init hoặc init_functions.sh trong initramfs")
    return reps


def pad(n, page):
    return (n + page - 1) // page * page


def patch_bootimg(d):
    ks, ka, rs, ra, ss, sa, ta, page, ver = struct.unpack("<9I", d[8:44])
    dtbo_size = struct.unpack_from("<I", d, 1632)[0] if ver >= 1 else 0
    dtb_size = struct.unpack_from("<I", d, 1648)[0] if ver >= 2 else 0
    sizes = [ks, rs, ss, dtbo_size, dtb_size]
    parts, off = [], page
    for n in sizes:
        parts.append(d[off:off + n])
        off += pad(n, page)
    tail = d[off:]
    kernel, ramdisk, second, dtbo, dtb = parts

    if ramdisk.startswith(ZSTD_MAGIC):
        cpio = unzstd(ramdisk)
    elif struct.unpack_from("<I", ramdisk, 0)[0] == LZ4_LEGACY_MAGIC:
        cpio = lz4_legacy_decode(ramdisk)
    else:
        sys.exit(f"Định dạng ramdisk không hỗ trợ: {ramdisk[:4].hex()}")

    if not cpio or not cpio.startswith(b"07070"):
        sys.exit("Lỗi giải nén cpio từ ramdisk")

    reps = build_cpio_replacements(cpio)
    patched_cpio, changed = patch_cpio_entries(cpio, reps)
    new_ramdisk = cpio_to_lz4_legacy(patched_cpio)

    sizes[1] = len(new_ramdisk)
    hdr = bytearray(d[:page])
    struct.pack_into("<I", hdr, 16, len(new_ramdisk))
    if ver >= 1 and dtbo_size:
        struct.pack_into("<Q", hdr, 1636, page + pad(ks, page) + pad(len(new_ramdisk), page) + pad(ss, page))

    sha = hashlib.sha1()
    blobs = [kernel, new_ramdisk, second, dtbo, dtb]
    for i, (blob, n) in enumerate(zip(blobs, sizes)):
        if i < 3 or (i == 3 and ver >= 1) or (i == 4 and ver >= 2):
            sha.update(blob + struct.pack("<I", n))
    hdr[576:608] = sha.digest().ljust(32, b"\0")

    out = bytes(hdr)
    for blob in blobs:
        out += blob + b"\0" * (pad(len(blob), page) - len(blob))
    return out + tail, changed



def add_tar_file(out_tar, path, content_bytes, mode=0o755):
    ti = tarfile.TarInfo(name=path)
    ti.size = len(content_bytes)
    ti.mode = mode
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    out_tar.addfile(ti, io.BytesIO(content_bytes))

def add_tar_symlink(out_tar, path, target):
    ti = tarfile.TarInfo(name=path)
    ti.type = tarfile.SYMTYPE
    ti.linkname = target
    ti.mode = 0o777
    out_tar.addfile(ti)

USB_STARTUP_SCRIPT = b"""#!/bin/sh
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /run /run/dbus /var/empty /vendor /lib/firmware/wifi /var/run/wpa_supplicant /tmp/xdg
chmod 700 /tmp/xdg
mount -t devpts devpts /dev/pts 2>/dev/null || true

for iface in ncm0 usb0 rndis0 eth0; do
    ip link set "$iface" up 2>/dev/null || true
    ip addr add 172.16.42.1/24 dev "$iface" 2>/dev/null || true
done
/usr/bin/telnetd -l /bin/sh -p 23 2>/dev/null || busybox telnetd -l /bin/sh -p 23 2>/dev/null || true

mount -t ext4 -o ro /dev/sda26 /vendor 2>/dev/null || true
cp -rn /vendor/etc/wifi/* /lib/firmware/wifi/ 2>/dev/null || true
cp -rn /vendor/etc/wifi/* /lib/firmware/ 2>/dev/null || true
ip link set wlan0 up 2>/dev/null || true
[ -f /etc/wpa_supplicant/wpa.conf ] && wpa_supplicant -B -i wlan0 -c /etc/wpa_supplicant/wpa.conf 2>/dev/null && udhcpc -b -i wlan0 2>/dev/null &

dbus-uuidgen > /etc/machine-id 2>/dev/null || true
dbus-daemon --system --fork 2>/dev/null || true
if [ -x /usr/libexec/Xorg ]; then
    /usr/libexec/Xorg :0 vt1 &
    sleep 3
    msm-fb-refresher --loop 2>/dev/null &
    python3 -c 'import fcntl, os, struct; fd = os.open("/dev/fb0", os.O_RDWR); fcntl.ioctl(fd, 0x4611, 0); b = bytearray(160); fcntl.ioctl(fd, 0x4600, b, True); struct.pack_into("<I", b, 96, 128); fcntl.ioctl(fd, 0x4601, b, True)' 2>/dev/null || true
    export DISPLAY=:0
    export XDG_RUNTIME_DIR=/tmp/xdg
    export XCURSOR_THEME=Adwaita
    export XCURSOR_SIZE=64
    export WINIT_X11_SCALE_FACTOR=3.0
    export SLINT_BACKEND=winit-software
    openbox 2>/dev/null &
    sleep 1
    if [ -x /usr/bin/cheip-shell ]; then
        while true; do
            /usr/bin/cheip-shell 2>/var/log/cheip-shell.log &
            SHELL_PID=$!
            sleep 2
            wmctrl -r :ACTIVE: -e 0,0,0,1080,2340 2>/dev/null || true
            wmctrl -r :ACTIVE: -b add,fullscreen 2>/dev/null || true
            wait $SHELL_PID
            sleep 1
        done &
    fi
fi
exec /usr/lib/systemd/systemd.real "$@"
"""

XORG_FBDEV = b"""Section "Device"
    Identifier "ExynosFB"
    Driver "fbdev"
    Option "fbdev" "/dev/fb0"
EndSection

Section "Screen"
    Identifier "MainScreen"
    Device "ExynosFB"
    DefaultDepth 24
    SubSection "Display"
        Depth 24
    EndSubSection
EndSection

Section "ServerFlags"
    Option "BlankTime" "0"
    Option "StandbyTime" "0"
    Option "SuspendTime" "0"
    Option "OffTime" "0"
    Option "DPMS" "false"
EndSection
"""

XORG_TOUCH = b"""Section "InputDevice"
    Identifier "Touchscreen"
    Driver "evdev"
    Option "Device" "/dev/input/event4"
    Option "Mode" "Absolute"
    Option "IgnoreRelativeAxes" "True"
    Option "IgnoreAbsoluteAxes" "False"
    Option "SendCoreEvents" "true"
EndSection

Section "ServerLayout"
    Identifier "MainLayout"
    Screen "MainScreen"
    InputDevice "Touchscreen" "CorePointer"
EndSection
"""

def fix_rootfs_targz(src_fileobj, dst_path):
    changed_overall = []
    src = tarfile.open(fileobj=src_fileobj, mode="r|gz")
    with gzip.GzipFile(dst_path, "wb", compresslevel=6, mtime=0) as gz:
        out = None
        for ti in src:
            if out is None:
                out = tarfile.open(fileobj=gz, mode="w|", format=src.format)
            name = ti.name.lstrip("./")
            if ti.isreg() and name == "boot/boot.img":
                data = src.extractfile(ti).read()
                new_boot, changed = patch_bootimg(data)
                ti.size = len(new_boot)
                out.addfile(ti, io.BytesIO(new_boot))
                changed_overall.extend(changed)
            elif name == "usr/lib/systemd/systemd" and ti.isreg():
                # Doi ten systemd goc thanh systemd.real de chen script mo Telnet/SSH truoc khi systemd chay
                ti.name = "./usr/lib/systemd/systemd.real"
                out.addfile(ti, src.extractfile(ti))
                wrapper = (
                    b"#!/bin/sh\n"
                    b"mount -t proc proc /proc 2>/dev/null || true\n"
                    b"mount -t sysfs sysfs /sys 2>/dev/null || true\n"
                    b"mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n"
                    b"mkdir -p /dev/pts /run /run/sshd /var/empty\n"
                    b"mount -t devpts devpts /dev/pts 2>/dev/null || true\n"
                    b"for iface in ncm0 usb0 rndis0 eth0; do\n"
                    b"    ip link set \"$iface\" up 2>/dev/null || true\n"
                    b"    ip addr add 172.16.42.1/24 dev \"$iface\" 2>/dev/null || true\n"
                    b"done\n"
                    b"nft flush ruleset 2>/dev/null || iptables -F 2>/dev/null || true\n"
                    b"/usr/bin/telnetd -l /bin/sh -p 23 2>/dev/null || busybox telnetd -l /bin/sh -p 23 2>/dev/null || true\n"
                    b"ssh-keygen -A 2>/dev/null || true\n"
                    b"/usr/bin/sshd.pam -o PermitRootLogin=yes -o PasswordAuthentication=yes 2>/dev/null || true\n"
                    b"exec /usr/lib/systemd/systemd.real \"$@\"\n"
                )
                add_tar_file(out, "./usr/lib/systemd/systemd", wrapper, 0o755)
                changed_overall.append("rootfs:pid1-systemd-wrapper")
            elif ti.isreg():
                out.addfile(ti, src.extractfile(ti))
            else:
                out.addfile(ti)
        if out is not None:
            add_tar_file(out, "./usr/local/bin/a50-usb-ssh.sh", USB_STARTUP_SCRIPT, 0o755)
            add_tar_file(out, "./etc/X11/xorg.conf.d/10-fbdev.conf", XORG_FBDEV, 0o644)
            add_tar_file(out, "./etc/X11/xorg.conf.d/40-libinput.conf", XORG_TOUCH, 0o644)
            if os.path.exists("cheip-shell"):
                add_tar_file(out, "./usr/bin/cheip-shell", open("cheip-shell", "rb").read(), 0o755)
            out.close()
    return changed_overall

def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) == 3 else src.rsplit(".", 1)[0] + "-patched.zip"
    if os.path.abspath(src) == os.path.abspath(dst):
        sys.exit("File xuat ra khong duoc trung ten file goc.")

    patched_items = []
    with zipfile.ZipFile(src) as zi, zipfile.ZipFile(dst, "w") as zo:
        for info in zi.infolist():
            ni = zipfile.ZipInfo(info.filename, info.date_time)
            ni.compress_type, ni.external_attr, ni.create_system = (
                info.compress_type, info.external_attr, info.create_system)
            if info.filename == TARGET_INSTALLER:
                text = zi.read(info).decode("utf-8")
                if OLD_EXT4 not in text:
                    sys.exit("Khong tim thay co ext4 trong " + TARGET_INSTALLER)
                text = text.replace(OLD_EXT4, NEW_EXT4)
                # Bo qua chia phan vung long, gan thang PMOS_BOOT=/dev/block/sda25 va ROOT_PARTITION=/dev/block/sda32
                text = text.replace(
                    "partition_install_device || :",
                    'PMOS_BOOT="/dev/block/sda25"; ROOT_PARTITION="/dev/block/sda32"'
                )
                zo.writestr(ni, text.encode("utf-8"))
                patched_items.append(TARGET_INSTALLER)
            elif info.filename.endswith("rootfs.tar.gz"):
                print("Dang dong goi lai", info.filename, "(mat khoang 1-2 phut)...", flush=True)
                tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".tgz",
                                                   dir=os.path.dirname(os.path.abspath(dst)) or ".")
                tmp.close()
                try:
                    with zi.open(info) as f:
                        changed = fix_rootfs_targz(f, tmp.name)
                    patched_items.extend(changed)
                    with zo.open(ni, "w", force_zip64=True) as w, open(tmp.name, "rb") as t:
                        shutil.copyfileobj(t, w, 1 << 20)
                finally:
                    os.remove(tmp.name)
            else:
                with zi.open(info) as f, zo.open(ni, "w", force_zip64=True) as w:
                    shutil.copyfileobj(f, w, 1 << 20)

    if len(patched_items) < 3:
        os.remove(dst)
        sys.exit("Ban va chua du cac thanh phan can thiet. Da huy xuat file.")

    print("Da va thanh cong:", ", ".join(patched_items))
    print("Xuat ra duy nhat file:", dst)


if __name__ == "__main__":
    main()
