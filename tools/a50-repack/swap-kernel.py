#!/usr/bin/env python3
import hashlib
import io
import os
import shutil
import struct
import sys
import tarfile
import tempfile
import zipfile

def pad(n, page):
    return (n + page - 1) // page * page

def extract_kernel_from_anykernel(ak_zip_path):
    with zipfile.ZipFile(ak_zip_path, "r") as z:
        candidates = [
            f for f in z.namelist()
            if os.path.basename(f) in ("Image", "Image.gz", "Image.gz-dtb", "zImage")
        ]
        if not candidates:
            sys.exit(f"Không tìm thấy file nhân (Image/Image.gz-dtb) trong {ak_zip_path}")
        candidates.sort(key=lambda x: len(os.path.basename(x)))
        print(f"Đang rút nhân '{candidates[0]}' từ {os.path.basename(ak_zip_path)}...")
        return z.read(candidates[0])

def rebuild_bootimg_with_new_kernel(d, new_kernel):
    ks, ka, rs, ra, ss, sa, ta, page, ver = struct.unpack("<9I", d[8:44])
    dtbo_size = struct.unpack_from("<I", d, 1632)[0] if ver >= 1 else 0
    dtb_size = struct.unpack_from("<I", d, 1648)[0] if ver >= 2 else 0
    sizes = [ks, rs, ss, dtbo_size, dtb_size]
    parts, off = [], page
    for n in sizes:
        parts.append(d[off:off + n])
        off += pad(n, page)
    tail = d[off:]
    _old_kernel, ramdisk, second, dtbo, dtb = parts

    sizes[0] = len(new_kernel)
    hdr = bytearray(d[:page])
    struct.pack_into("<I", hdr, 8, len(new_kernel))
    if ver >= 1 and dtbo_size:
        struct.pack_into("<Q", hdr, 1636, page + pad(len(new_kernel), page) + pad(rs, page) + pad(ss, page))

    sha = hashlib.sha1()
    blobs = [new_kernel, ramdisk, second, dtbo, dtb]
    for i, (blob, n) in enumerate(zip(blobs, sizes)):
        if i < 3 or (i == 3 and ver >= 1) or (i == 4 and ver >= 2):
            sha.update(blob + struct.pack("<I", n))
    hdr[576:608] = sha.digest().ljust(32, b"\0")

    out = bytes(hdr)
    for blob in blobs:
        out += blob + b"\0" * (pad(len(blob), page) - len(blob))
    return out + tail

def repack_rootfs(src_fileobj, dst_path, new_kernel):
    import gzip
    patched = False
    src = tarfile.open(fileobj=src_fileobj, mode="r|gz")
    with gzip.GzipFile(dst_path, "wb", compresslevel=6, mtime=0) as gz:
        out = None
        for ti in src:
            if out is None:
                out = tarfile.open(fileobj=gz, mode="w|", format=src.format)
            name = ti.name.lstrip("./")
            if ti.isreg() and name == "boot/boot.img":
                data = src.extractfile(ti).read()
                new_boot = rebuild_bootimg_with_new_kernel(data, new_kernel)
                ti.size = len(new_boot)
                out.addfile(ti, io.BytesIO(new_boot))
                patched = True
            elif ti.isreg():
                out.addfile(ti, src.extractfile(ti))
            else:
                out.addfile(ti)
        if out is not None:
            out.close()
    return patched

def main():
    if len(sys.argv) != 4:
        sys.exit("Cách dùng: python3 swap-kernel.py <ban_permissive.zip> <mint_kernel.zip> <ten_xuat_ra.zip>")
    base_zip, mint_zip, out_zip = sys.argv[1], sys.argv[2], sys.argv[3]
    new_kernel = extract_kernel_from_anykernel(mint_zip)
    ok = False
    with zipfile.ZipFile(base_zip) as zi, zipfile.ZipFile(out_zip, "w") as zo:
        for info in zi.infolist():
            ni = zipfile.ZipInfo(info.filename, info.date_time)
            ni.compress_type, ni.external_attr, ni.create_system = (
                info.compress_type, info.external_attr, info.create_system)
            if info.filename.endswith("rootfs.tar.gz"):
                print("Đang đóng gói lại", info.filename, "...", flush=True)
                tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".tgz",
                                                   dir=os.path.dirname(os.path.abspath(out_zip)) or ".")
                tmp.close()
                try:
                    with zi.open(info) as f:
                        ok = repack_rootfs(f, tmp.name, new_kernel)
                    with zo.open(ni, "w", force_zip64=True) as w, open(tmp.name, "rb") as t:
                        shutil.copyfileobj(t, w, 1 << 20)
                finally:
                    os.remove(tmp.name)
            else:
                with zi.open(info) as f, zo.open(ni, "w", force_zip64=True) as w:
                    shutil.copyfileobj(f, w, 1 << 20)
    if not ok:
        os.remove(out_zip)
        sys.exit("Lỗi: Không tìm thấy boot/boot.img trong rootfs.tar.gz")
    print("Hoàn tất! Đã tạo:", out_zip)

main()
