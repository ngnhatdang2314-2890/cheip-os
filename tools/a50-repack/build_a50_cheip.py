import sys, os, io, gzip, struct, hashlib, zipfile, tarfile, tempfile, shutil, subprocess

def pad(n, page):
    return (n + page - 1) // page * page

def extract_mint_kernel(ak_zip_path):
    with zipfile.ZipFile(ak_zip_path, "r") as z:
        for name in z.namelist():
            base = os.path.basename(name)
            if base in ("Image", "Image.gz", "Image.lz4", "zImage"):
                return z.read(name)
    sys.exit("Khong tim thay kernel Image trong Mint zip")

def patch_bootimg(boot_bytes, new_kernel):
    ks, ka, rs, ra, ss, sa, ta, page, ver = struct.unpack("<9I", boot_bytes[8:44])
    dtbo_size = struct.unpack_from("<I", boot_bytes, 1632)[0] if ver >= 1 else 0
    dtb_size = struct.unpack_from("<I", boot_bytes, 1648)[0] if ver >= 2 else 0
    sizes = [ks, rs, ss, dtbo_size, dtb_size]
    parts, off = [], page
    for n in sizes:
        parts.append(boot_bytes[off:off + n])
        off += pad(n, page)
    tail = boot_bytes[off:]
    _old_kernel, ramdisk, second, dtbo, dtb = parts

    # Patch initramfs (force SELinux permissive + start telnetd & cheip boot script)
    if ramdisk[:4] == b"\x28\xb5\x2f\xfd":
        cpio = subprocess.run(["zstd", "-d", "-c"], input=ramdisk, capture_output=True, check=True).stdout
    elif ramdisk[:2] == b"\x1f\x8b":
        cpio = gzip.decompress(ramdisk)
    elif ramdisk[:4] == b"\x02\x21\x4c\x18":
        cpio = subprocess.run(["lz4", "-d", "-c"], input=ramdisk, capture_output=True, check=True).stdout
    else:
        cpio = ramdisk
    old_jump = b"jump_init_2nd"
    new_jump = (
        b"mkdir -p /sys/fs/selinux\n"
        b"mount -t selinuxfs selinuxfs /sys/fs/selinux 2>/dev/null || true\n"
        b"echo 0 > /sys/fs/selinux/enforce 2>/dev/null || true\n"
        b"for iface in ncm0 usb0 rndis0 eth0; do\n"
        b"    ip link set \"$iface\" up 2>/dev/null || true\n"
        b"    ip addr add 172.16.42.1/24 dev \"$iface\" 2>/dev/null || true\n"
        b"done\n"
        b"jump_init_2nd"
    )
    if old_jump in cpio:
        cpio = cpio.replace(old_jump, new_jump, 1)
    new_ramdisk = subprocess.run(["lz4", "-l", "-9", "-c"], input=cpio, capture_output=True, check=True).stdout

    sizes[0] = len(new_kernel)
    sizes[1] = len(new_ramdisk)
    hdr = bytearray(boot_bytes[:page])
    struct.pack_into("<I", hdr, 8, len(new_kernel))
    struct.pack_into("<I", hdr, 16, len(new_ramdisk))

    sha = hashlib.sha1()
    blobs = [new_kernel, new_ramdisk, second, dtbo, dtb]
    for i, (blob, n) in enumerate(zip(blobs, sizes)):
        if i < 3 or (i == 3 and ver >= 1) or (i == 4 and ver >= 2):
            sha.update(blob + struct.pack("<I", n))
    hdr[576:608] = sha.digest().ljust(32, b"\0")

    out = bytes(hdr)
    for blob in blobs:
        out += blob + b"\0" * (pad(len(blob), page) - len(blob))
    return out + tail

def add_tar_file(out_tar, path, content_bytes, mode=0o755):
    ti = tarfile.TarInfo(name=path)
    ti.size = len(content_bytes)
    ti.mode = mode
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    out_tar.addfile(ti, io.BytesIO(content_bytes))

BOOT_SCRIPT = b"""#!/bin/sh
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /run /run/dbus /var/empty /vendor /lib/firmware/wifi /var/run/wpa_supplicant /tmp/xdg
chmod 700 /tmp/xdg
mount -t devpts devpts /dev/pts 2>/dev/null || true

# 1. USB Network & Telnet/SSH
for iface in ncm0 usb0 rndis0 eth0; do
    ip link set "$iface" up 2>/dev/null || true
    ip addr add 172.16.42.1/24 dev "$iface" 2>/dev/null || true
done
/usr/bin/telnetd -l /bin/sh -p 23 2>/dev/null || busybox telnetd -l /bin/sh -p 23 2>/dev/null || true

# 2. Vendor Wi-Fi Firmware (mx140)
mount -t ext4 -o ro /dev/sda26 /vendor 2>/dev/null || true
cp -rn /vendor/etc/wifi/* /lib/firmware/wifi/ 2>/dev/null || true
cp -rn /vendor/etc/wifi/* /lib/firmware/ 2>/dev/null || true
ip link set wlan0 up 2>/dev/null || true

# 3. DBus & Xorg (fbdev + evdev touchscreen) + Samsung DECON Wakeup + Cheip Shell
dbus-uuidgen > /etc/machine-id 2>/dev/null || true
dbus-daemon --system --fork 2>/dev/null || true
if [ -x /usr/libexec/Xorg ]; then
    /usr/libexec/Xorg :0 vt1 &
    sleep 3
    python3 -c 'import fcntl, os, struct; fd = os.open("/dev/fb0", os.O_RDWR); b = bytearray(160); fcntl.ioctl(fd, 0x4600, b, True); struct.pack_into("<I", b, 96, 128); fcntl.ioctl(fd, 0x4601, b, True)' 2>/dev/null || true
    export DISPLAY=:0
    export XDG_RUNTIME_DIR=/tmp/xdg
    export SLINT_BACKEND=winit-software
    while true; do
        /usr/bin/cheip-shell 2>/var/log/cheip-shell.log || true
        sleep 2
    done &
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
"""

XORG_TOUCH = b"""Section "InputDevice"
    Identifier "Touchscreen"
    Driver "evdev"
    Option "Device" "/dev/input/event4"
    Option "SendCoreEvents" "true"
EndSection
"""

def main():
    in_zip, mint_zip, shell_bin, out_zip = sys.argv[1:5]
    new_kernel = extract_mint_kernel(mint_zip)
    shell_bytes = open(shell_bin, "rb").read()

    with zipfile.ZipFile(in_zip, "r") as zi, zipfile.ZipFile(out_zip, "w") as zo:
        for info in zi.infolist():
            ni = zipfile.ZipInfo(info.filename, info.date_time)
            ni.compress_type = info.compress_type
            ni.external_attr = info.external_attr
            ni.create_system = info.create_system

            if info.filename == "chroot/bin/pmos_install":
                text = zi.read(info).decode("utf-8")
                text = text.replace('-O "^metadata_csum,^huge_file"', '-O "^metadata_csum,^huge_file,^orphan_file"')
                text = text.replace(
                    "partition_install_device || :",
                    'PMOS_BOOT="/dev/block/sda25"; ROOT_PARTITION="/dev/block/sda32"'
                )
                zo.writestr(ni, text.encode("utf-8"))
            elif info.filename.endswith("rootfs.tar.gz"):
                tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".tgz", dir=".")
                tmp.close()
                try:
                    src = tarfile.open(fileobj=zi.open(info), mode="r|gz")
                    with gzip.GzipFile(tmp.name, "wb", compresslevel=6, mtime=0) as gz:
                        out = None
                        for ti in src:
                            if out is None:
                                out = tarfile.open(fileobj=gz, mode="w|", format=src.format)
                            name = ti.name.lstrip("./")
                            if ti.isreg() and name == "boot/boot.img":
                                nb = patch_bootimg(src.extractfile(ti).read(), new_kernel)
                                ti.size = len(nb)
                                out.addfile(ti, io.BytesIO(nb))
                            elif ti.isreg() and name == "usr/lib/systemd/systemd":
                                ti.name = "./usr/lib/systemd/systemd.real"
                                out.addfile(ti, src.extractfile(ti))
                                add_tar_file(out, "./usr/lib/systemd/systemd", BOOT_SCRIPT, 0o755)
                            elif ti.isreg():
                                out.addfile(ti, src.extractfile(ti))
                            else:
                                out.addfile(ti)
                        if out is not None:
                            add_tar_file(out, "./usr/bin/cheip-shell", shell_bytes, 0o755)
                            add_tar_file(out, "./etc/X11/xorg.conf.d/10-fbdev.conf", XORG_FBDEV, 0o644)
                            add_tar_file(out, "./etc/X11/xorg.conf.d/40-libinput.conf", XORG_TOUCH, 0o644)
                            out.close()
                    with zo.open(ni, "w", force_zip64=True) as w, open(tmp.name, "rb") as t:
                        shutil.copyfileobj(t, w, 1 << 20)
                finally:
                    os.remove(tmp.name)
            else:
                with zi.open(info) as f, zo.open(ni, "w", force_zip64=True) as w:
                    shutil.copyfileobj(f, w, 1 << 20)
    print("HOAN TAT XUAT ROM CHEIP OS CHO GALAXY A50:", out_zip)

if __name__ == "__main__":
    main()
