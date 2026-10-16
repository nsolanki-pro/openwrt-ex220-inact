#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# Decode the TP-Link "misc_ro" partition (EX220 v2 and similar NAND boards).
#
# misc_ro is a little-endian JFFS2 filesystem whose files are named after
# addresses in the vendor's flat "factory" layout (e.g. 0x0014F100 = MAC).
# This tool parses the JFFS2 image directly (no mount, no kernel needed),
# extracts the files and interprets the known entries, including the
# MT7915 EEPROM / calibration data embedded in 0x00180000.
#
# Grab a dump read-only from a running OpenWrt:
#   ssh root@router 'cat /dev/mtd2' > misc_ro.bin   (or: tplink-misc-ro.py fetch)
#
# Usage:
#   tplink-misc-ro.py fetch  HOST -o misc_ro.bin
#   tplink-misc-ro.py list    misc_ro.bin
#   tplink-misc-ro.py dump    misc_ro.bin [--show-secrets]
#   tplink-misc-ro.py extract misc_ro.bin -o outdir/
#   tplink-misc-ro.py eeprom  misc_ro.bin -o mt7915_eeprom_dbdc.bin [--precal]
#   tplink-misc-ro.py diff-eeprom a.bin b.bin
#
# Any command taking an image also accepts a directory of already-extracted
# files (as produced by "extract" or copied off a mounted misc_ro).

import argparse
import lzma
import os
import struct
import subprocess
import sys
import zlib

JFFS2_MAGIC = 0x1985
NODETYPE_DIRENT = 0xE001
NODETYPE_INODE = 0xE002

COMPR_NONE, COMPR_ZERO, COMPR_RTIME = 0x00, 0x01, 0x02
COMPR_COPY, COMPR_ZLIB, COMPR_LZMA = 0x04, 0x06, 0x08

MT7915_EEPROM_SIZE = 0xE00
MT7915_CHIP_IDS = (0x7915, 0x7916, 0x7981, 0x7986)


def jffs2_crc(data):
    # JFFS2 uses crc32 seeded with 0 and no final inversion
    return zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF


def rtime_decompress(src, dlen):
    out = bytearray()
    positions = [0] * 256
    pos = 0
    while len(out) < dlen and pos + 1 < len(src):
        value, repeat = src[pos], src[pos + 1]
        pos += 2
        out.append(value)
        backoffs = positions[value]
        positions[value] = len(out)
        for _ in range(repeat):
            out.append(out[backoffs])
            backoffs += 1
    return bytes(out[:dlen])


def lzma_decompress(src, dlen):
    # Parameters match linux/fs/jffs2/compr_lzma.c
    filt = [{"id": lzma.FILTER_LZMA1, "dict_size": 0x2000,
             "lc": 0, "lp": 0, "pb": 0}]
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filt)
    return dec.decompress(src, max_length=dlen)


def decompress(compr, data, dlen):
    if compr == COMPR_NONE or compr == COMPR_COPY:
        return data[:dlen]
    if compr == COMPR_ZERO:
        return bytes(dlen)
    if compr == COMPR_ZLIB:
        try:
            return zlib.decompress(data)[:dlen]
        except zlib.error:
            return zlib.decompress(data, -15)[:dlen]
    if compr == COMPR_RTIME:
        return rtime_decompress(data, dlen)
    if compr == COMPR_LZMA:
        return lzma_decompress(data, dlen)
    raise ValueError("unsupported jffs2 compression %#x" % compr)


def parse_jffs2(img):
    """Return {path: (mode, bytes)} for the newest version of every file."""
    dirents = {}   # (pino, name) -> (version, ino, type)
    inodes = {}    # ino -> [(version, offset, dsize, isize, mode, data)]
    bad = 0
    off = 0
    end = len(img) - 12
    while off < end:
        magic, ntype, totlen, hcrc = struct.unpack_from("<HHII", img, off)
        if magic != JFFS2_MAGIC or totlen < 12 or off + totlen > len(img) \
                or jffs2_crc(img[off:off + 8]) != hcrc:
            off += 4
            continue

        if ntype == NODETYPE_DIRENT and totlen >= 40:
            (pino, ver, ino, _mct, nsize, dtype, _u0, _u1,
             ncrc, namecrc) = struct.unpack_from("<IIIIBBBBII", img, off + 12)
            name = img[off + 40:off + 40 + nsize]
            if jffs2_crc(img[off:off + 32]) == ncrc and \
                    jffs2_crc(name) == namecrc:
                key = (pino, name.decode("latin-1"))
                if key not in dirents or dirents[key][0] < ver:
                    dirents[key] = (ver, ino, dtype)
            else:
                bad += 1
        elif ntype == NODETYPE_INODE and totlen >= 68:
            (ino, ver, mode, _uid, _gid, isize, _at, _mt, _ct, doff,
             csize, dsize, compr, _ucompr, _flags, dcrc,
             ncrc) = struct.unpack_from("<IIIHHIIIIIIIBBHII", img, off + 12)
            raw = img[off + 68:off + 68 + csize]
            if jffs2_crc(img[off:off + 60]) == ncrc and \
                    (csize == 0 or jffs2_crc(raw) == dcrc):
                try:
                    data = decompress(compr, raw, dsize)
                except Exception as e:  # keep going, report later
                    print("warning: ino %d v%d: %s" % (ino, ver, e),
                          file=sys.stderr)
                    data = bytes(dsize)
                inodes.setdefault(ino, []).append(
                    (ver, doff, dsize, isize, mode, data))
            else:
                bad += 1
        off += (totlen + 3) & ~3

    files = {}
    for (pino, name), (_ver, ino, _dtype) in dirents.items():
        if ino == 0 or ino not in inodes:      # deleted, or a directory
            continue
        nodes = sorted(inodes[ino])
        isize, mode = nodes[-1][3], nodes[-1][4]
        buf = bytearray(isize)
        for _ver, doff, dsize, _isz, _m, data in nodes:
            buf[doff:doff + dsize] = data[:max(0, min(dsize, isize - doff))]
        prefix = "" if pino == 1 else "ino%d/" % pino
        files[prefix + name] = (mode, bytes(buf))
    if bad:
        print("note: skipped %d nodes with bad CRC (stale/obsolete)" % bad,
              file=sys.stderr)
    return files


def load(path):
    if os.path.isdir(path):
        out = {}
        for name in sorted(os.listdir(path)):
            p = os.path.join(path, name)
            if os.path.isfile(p):
                with open(p, "rb") as f:
                    out[name] = (os.stat(p).st_mode, f.read())
        return out
    with open(path, "rb") as f:
        return parse_jffs2(f.read())


# ---------------------------------------------------------------- decoders

def fmt_mac(b):
    return ":".join("%02x" % x for x in b[:6])


def cstr(b):
    return b.split(b"\0", 1)[0].decode("latin-1")


def redact(s, show):
    if show or len(s) <= 4:
        return s
    return s[:2] + "*" * (len(s) - 4) + s[-2:]


def find_eeproms(blob):
    """Yield offsets of MT79xx EEPROM images (64 KiB aligned)."""
    for off in range(0, len(blob) - MT7915_EEPROM_SIZE + 1, 0x10000):
        if struct.unpack_from("<H", blob, off)[0] in MT7915_CHIP_IDS:
            yield off


def nonzero_regions(blob, gran=0x1000):
    regions, start = [], None
    for off in range(0, len(blob), gran):
        chunk = blob[off:off + gran]
        used = chunk.strip(b"\0") and chunk.strip(b"\xff")
        if used and start is None:
            start = off
        elif not used and start is not None:
            regions.append((start, off))
            start = None
    if start is not None:
        regions.append((start, len(blob)))
    return regions


def decode_mt7915(e, indent="    "):
    p = lambda *a: print(indent + " ".join(str(x) for x in a))
    chip, ver = struct.unpack_from("<HH", e, 0)
    p("chip id        : %#06x" % chip)
    p("version        : %#06x" % ver)
    p("mac (band0)    : %s" % fmt_mac(e[0x004:]))
    p("mac (band1)    : %s" % fmt_mac(e[0x00a:]))
    p("ddie ft ver    : %#04x   adie ft ver: %#04x" % (e[0x050], e[0x9a0]))
    cal = e[0x062]
    p("do_pre_cal     : %#04x  (group=%s dpd2g=%s dpd5g=%s)" % (
        cal, bool(cal & 1), bool(cal & 4), bool(cal & 2)))
    wc = e[0x190:0x198]
    band = {0: "default", 1: "5GHz", 2: "2.4GHz", 3: "dual"}
    p("wifi_conf      : %s" % wc.hex(" "))
    p("  tx path      : %d   rx path: %d" % (wc[0] & 7, (wc[0] >> 3) & 7))
    p("  band0 sel    : %s   band1 sel: %s" % (
        band[wc[0] >> 6], band[wc[1] >> 6]))
    p("  tssi         : 2g0=%s 5g0=%s 5g1=%s" % (
        bool(wc[7] & 1), bool(wc[7] & 4), bool(wc[7] & 0x10)))

    def half_dbm(v):
        return "%5.1f" % (v / 2)
    pw2 = [e[0x2fc + i * 3] for i in range(4)]
    p("tx power 2.4G  : per chain (dBm) " + " ".join(half_dbm(v) for v in pw2))
    grp = ["ch36-48", "ch52-64", "ch100-112", "ch116-128",
           "ch132-144", "ch149-165", "?", "?"]
    for c in range(4):
        base = 0x34b + c * 12
        vals = " ".join(half_dbm(e[base + g]) for g in range(6))
        p("tx power 5G c%d: %s  (%s)" % (c, vals, ", ".join(grp[:6])))

    def delta(v):
        if not v & 0x80:
            return "  off"
        d = v & 0x3f
        return "%+5.1f" % ((d if v & 0x40 else -d) / 2)
    p("rate delta 2G  : " + " ".join(delta(v) for v in e[0x252:0x252 + 14]))
    p("rate delta 5G  : " + " ".join(delta(v) for v in e[0x29d:0x29d + 14]))


def describe(name, data, show):
    known = {
        "0x0014F100": "base MAC address",
        "0x0014F1E0": "MAC address (copy)",
        "0x0014F1F0": "u32 flag",
        "0x0014F200": "u32 (product/hw id?)",
        "0x0014F300": "device id hash (sensitive)",
        "0x0014F500": "serial number (sensitive)",
        "0x0014FD00": "default credentials / PIN block (sensitive)",
        "0x00180000": "radio data (MT7915 EEPROM + calibration)",
    }
    label = known.get(name, "unknown")
    print("%-12s %7d  %s" % (name, len(data), label))
    ind = "    "
    if len(data) == 6 and "MAC" in label:
        print(ind + fmt_mac(data))
    elif len(data) == 4:
        print(ind + "le=%#010x  be=%#010x  raw=%s" % (
            struct.unpack("<I", data)[0], struct.unpack(">I", data)[0],
            data.hex()))
    elif name in ("0x0014F300", "0x0014F500"):
        print(ind + redact(cstr(data), show))
    elif name == "0x0014FD00":
        print(ind + "first string: " + redact(cstr(data), show))
        if show:
            print(ind + data.hex(" "))
    elif name == "0x00180000" or len(data) >= MT7915_EEPROM_SIZE:
        for s, e in nonzero_regions(data):
            print(ind + "data at %#08x-%#08x (%d bytes)" % (s, e, e - s))
        for off in find_eeproms(data):
            print(ind + "MT79xx EEPROM at offset %#x:" % off)
            decode_mt7915(data[off:off + MT7915_EEPROM_SIZE], ind * 2)
    else:
        txt = cstr(data)
        if txt and all(32 <= ord(c) < 127 for c in txt):
            print(ind + redact(txt, show))
        else:
            print(ind + data[:64].hex(" "))


# ---------------------------------------------------------------- commands

def cmd_fetch(a):
    # read-only: just streams the raw partition, nothing is mounted/written
    with open(a.output, "wb") as f:
        subprocess.run(["ssh", "-o", "BatchMode=yes", "root@" + a.host,
                        "cat /dev/$(grep '\"%s\"' /proc/mtd | cut -d: -f1)"
                        % a.partition], stdout=f, check=True)
    print("wrote %s (%d bytes)" % (a.output, os.path.getsize(a.output)))


def cmd_list(a):
    for name, (mode, data) in sorted(load(a.image).items()):
        print("%-12s %7d  %06o" % (name, len(data), mode & 0o777777))


def cmd_dump(a):
    for name, (_mode, data) in sorted(load(a.image).items()):
        describe(name, data, a.show_secrets)


def cmd_extract(a):
    os.makedirs(a.output, exist_ok=True)
    for name, (_mode, data) in load(a.image).items():
        p = os.path.join(a.output, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        print("%s (%d bytes)" % (p, len(data)))


def get_eeprom(a):
    files = load(a.image)
    blob = files.get(a.file, (0, b""))[1]
    offs = list(find_eeproms(blob))
    if not offs:
        sys.exit("no MT79xx EEPROM found in %s" % a.file)
    return blob, offs[0]


def cmd_eeprom(a):
    blob, off = get_eeprom(a)
    e = blob[off:off + MT7915_EEPROM_SIZE]
    out = e
    if a.precal:
        # mt7915 expects precal right after the EEPROM at MT_EE_PRECAL
        # (0xe10); vendor layout keeps the same relative offset.
        out = blob[off:]
    with open(a.output, "wb") as f:
        f.write(out)
    print("EEPROM at %s+%#x, wrote %d bytes to %s" % (
        a.file, off, len(out), a.output))
    decode_mt7915(e)


def cmd_diff(a):
    x = open(a.a, "rb").read()[:MT7915_EEPROM_SIZE]
    y = open(a.b, "rb").read()[:MT7915_EEPROM_SIZE]
    n = 0
    for off in range(0, min(len(x), len(y)), 16):
        if x[off:off + 16] != y[off:off + 16]:
            n += 1
            print("%04x  %s\n      %s" % (off, x[off:off + 16].hex(" "),
                                         y[off:off + 16].hex(" ")))
    print("%d of %d lines differ" % (n, MT7915_EEPROM_SIZE // 16))


def main():
    ap = argparse.ArgumentParser(description=__doc__ if False else
                                 "Decode TP-Link misc_ro (JFFS2) partition")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("fetch", help="read raw partition over ssh")
    s.add_argument("host")
    s.add_argument("-p", "--partition", default="misc_ro")
    s.add_argument("-o", "--output", default="misc_ro.bin")
    s.set_defaults(fn=cmd_fetch)

    for name, fn, h in (("list", cmd_list, "list files"),
                        ("dump", cmd_dump, "decode known entries"),
                        ("extract", cmd_extract, "extract all files"),
                        ("eeprom", cmd_eeprom, "write MT7915 EEPROM")):
        s = sub.add_parser(name, help=h)
        s.add_argument("image", help="raw misc_ro dump or extracted dir")
        s.set_defaults(fn=fn)
        if name == "dump":
            s.add_argument("--show-secrets", action="store_true")
        if name == "extract":
            s.add_argument("-o", "--output", required=True)
        if name == "eeprom":
            s.add_argument("-o", "--output",
                           default="mt7915_eeprom_dbdc.bin")
            s.add_argument("-f", "--file", default="0x00180000")
            s.add_argument("--precal", action="store_true",
                           help="also include data following the EEPROM")

    s = sub.add_parser("diff-eeprom", help="compare two EEPROM images")
    s.add_argument("a")
    s.add_argument("b")
    s.set_defaults(fn=cmd_diff)

    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
