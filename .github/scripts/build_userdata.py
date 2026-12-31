#!/usr/bin/env python3
"""Build the uke macOS userdata root image on a macOS host (GitHub runner).

Run inside the UniXNU checkout (cwd = UniXNU), PYTHONPATH=scripts, after
`./unixnu ipsw fetch OS Cryptex1,SystemOS Cryptex1,AppOS`.

Subcommands:
  tables  compute scripts/policies/26C5035r/<NAME>/hashes.bin for the three
          windows and verify them against the pinned manifest.header.bin
  pack    assemble userdata-root.img (SHNGROOT v2) + userdata-root.json
  parts   xz-compress the image into fixed-size raw parts + plain sha256
"""
import argparse
import contextlib
import hashlib
import json
import lzma
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, 'scripts')
from unixnu import ipsw as iu  # noqa: E402
from unixnu import userdata as ud  # noqa: E402

MIB = 1 << 20
BUILD = '26C5035r'
WINDOWS = [('OS', '141-22233-021.dmg.aea'), ('SystemOS', '141-22145-021.dmg.aea'), ('App', '141-22106-021.dmg')]
OBJECTS = ['OS.vroot', 'SystemOS.vroot', 'App.vroot']
CAPACITY = (0x38417fa - 0x2d3000 + 1) * 4096


def align(value, unit=MIB):
    return (value + unit - 1) // unit * unit


def plain_images(cache, dev):
    out = {}
    for name, member in WINDOWS:
        p = cache / member
        if not p.is_file():
            raise SystemExit(f'missing member in cache: {p}')
        if p.suffix == '.aea':
            p = iu.decrypt_aea(p)
        out[name] = p
    return out


def size_of(dmg):
    """Raw disk size: hdiutil's answer, or the file size for a bare raw container."""
    try:
        return ud.image_size(dmg)
    except Exception as error:  # noqa: BLE001
        print(f'image_size({dmg.name}) via hdiutil failed ({error}); using file size', flush=True)
        return dmg.stat().st_size


def raw_blocks(dmg, size):
    """Yield the raw disk bytes of a dmg: hdiutil attach/read, or the bare file itself."""
    try:
        with contextlib.closing(ud.disk_blocks(dmg, size)) as it:
            for data in it:
                yield data
        return
    except Exception as error:  # noqa: BLE001
        print(f'disk_blocks({dmg.name}) via hdiutil failed ({error}); reading the file directly', flush=True)
    with dmg.open('rb') as f:
        done = 0
        while done < size:
            data = f.read(min(ud.CHUNK, size - done))
            if not data:
                raise SystemExit(f'{dmg.name}: short raw file ({done} of {size} bytes)')
            done += len(data)
            yield data


def blocks_4096(dmg, size):
    """Yield 4096-byte blocks of the raw disk image."""
    buf = b''
    for data in raw_blocks(dmg, size):
        buf += data
        while len(buf) >= 4096:
            yield buf[:4096]
            buf = buf[4096:]
    if buf:
        raise SystemExit(f'short tail of {len(buf)} bytes from {dmg}')


def cmd_tables(args):
    cache, dev = Path('out/ipsw') / BUILD, Path(args.device)
    images = plain_images(cache, dev)
    out = {}
    for name, dmg in images.items():
        size = size_of(dmg)
        hashes_path = dev / 'scripts/policies' / BUILD / name / 'hashes.bin'
        if hashes_path.parent.is_dir() is False:
            raise SystemExit(f'missing policy dir for {name}')
        image_hash, table_hash = hashlib.sha256(), hashlib.sha256()
        count = 0
        with hashes_path.open('wb') as f:
            for blk in blocks_4096(dmg, size):
                digest = hashlib.sha256(blk).digest()
                image_hash.update(blk)
                table_hash.update(digest)
                f.write(digest)
                count += 1
        hdr_path = hashes_path.parent / 'manifest.header.bin'
        hdr = hdr_path.read_bytes()
        if hdr[:8] != b'VROOT01\0':
            raise SystemExit(f'{hdr_path}: bad magic')
        version, header_bytes, block_bytes, _flags = struct.unpack_from('<4I', hdr, 8)
        h_image_bytes, h_count = struct.unpack_from('<2Q', hdr, 24)
        h_image_sha, h_table_sha = hdr[56:88], hdr[88:120]
        ok = (version == 1 and block_bytes == 4096 and h_image_bytes == size and h_count == count
              and h_image_sha == image_hash.digest() and h_table_sha == table_hash.digest())
        print(f'{name}: raw {size} bytes, {count} blocks, table {hashes_path.stat().st_size} bytes, '
              f'image {image_hash.hexdigest()}, table {table_hash.hexdigest()}, header check {"OK" if ok else "MISMATCH"}')
        if not ok:
            raise SystemExit(f'{name}: computed hashes do not match the pinned header {hdr_path} '
                             f'(size {size} vs {h_image_bytes}, blocks {count} vs {h_count}, '
                             f'image {image_hash.hexdigest()} vs {h_image_sha.hex()}, table {table_hash.hexdigest()} vs {h_table_sha.hex()})')
        out[name] = {'size': size, 'blocks': count, 'image_sha256': image_hash.hexdigest(),
                     'table_sha256': table_hash.hexdigest(), 'table_file': str(hashes_path)}
    Path(args.out).write_text(json.dumps(out, indent=2) + '\n')


def cmd_pack(args):
    cache, dev = Path('out/ipsw') / BUILD, Path(args.device)
    images = plain_images(cache, dev)
    windows = []
    for name in [w[0] for w in WINDOWS]:
        windows.append((name, images[name], size_of(images[name])))
    objects = []
    for obj in OBJECTS:
        name = obj[:-len('.vroot')]
        p = dev / 'scripts/policies' / BUILD / name / 'hashes.bin'
        if not p.is_file():
            raise SystemExit(f'missing table: {p} (run tables first)')
        objects.append((obj, p))
    cursor, layout = MIB, []
    for name, dmg, size in windows:
        layout.append((name, cursor, size))
        cursor += align(size)
    obj_layout = []
    for name, p in objects:
        size = p.stat().st_size
        obj_layout.append((name, cursor, size, p))
        cursor += align(size)
    total = cursor
    print(f'image {total} bytes ({total / 2**30:.2f} GiB), partition capacity {CAPACITY} bytes')
    if total > CAPACITY:
        raise SystemExit('image larger than the userdata partition')
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    entries, object_entries = [], []
    header = bytearray(4096)
    header[0:8] = b'SHNGROOT'
    struct.pack_into('<IIQ', header, 8, 2, len(windows) + len(objects), total)
    rows = []
    with out.open('wb') as target:
        target.truncate(total)
        for index, (name, dmg, size) in enumerate(windows):
            offset = layout[index][1]
            digest = hashlib.sha256()
            target.seek(offset)
            done = 0
            write = target.write
            for data in raw_blocks(dmg, size):
                digest.update(data)
                write(data)
                done += len(data)
            if done != size:
                raise SystemExit(f'{dmg.name}: got {done} bytes, expected {size}')
            entries.append((name, offset, size, digest.digest()))
            rows.append((name, offset, size, digest.digest(), 512, 1))
            print(f'window {name}: {size} bytes at {offset:#x} sha256 {digest.hexdigest()}', flush=True)
        for name, offset, size, p in obj_layout:
            data = p.read_bytes()
            if len(data) != size:
                raise SystemExit(f'short read {p}')
            target.seek(offset)
            target.write(data)
            digest = hashlib.sha256(data).digest()
            object_entries.append((name, offset, size, digest))
            rows.append((name, offset, size, digest, 4096, 3))
            print(f'object {name}: {size} bytes at {offset:#x} sha256 {digest.hex()}', flush=True)
        for index, (name, offset, size, digest, block, flags) in enumerate(rows):
            struct.pack_into('<32sQQII32s40s', header, 24 + 128 * index, name.encode(), offset, size,
                             block, flags, digest, bytes(40))
        header[4064:4096] = hashlib.sha256(bytes(header[:4064])).digest()
        target.seek(0)
        target.write(header)
    image_sha = hashlib.sha256()
    with out.open('rb') as f:
        for chunk in iter(lambda: f.read(8 * MIB), b''):
            image_sha.update(chunk)
    report = {'image_bytes': total, 'image_sha256': image_sha.hexdigest(),
              'manifest_sha256': hashlib.sha256(bytes(header)).hexdigest(),
              'windows': [{'name': n, 'offset': o, 'size': s, 'sha256': d.hex()} for n, o, s, d in entries],
              'objects': [{'name': n, 'offset': o, 'size': s, 'sha256': d.hex()} for n, o, s, d in object_entries],
              'userdata_bytes': CAPACITY,
              'flash_command': f'fastboot flash userdata {out.name}'}
    Path(str(out) + '.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'image sha256 {image_sha.hexdigest()}')
    print(f'manifest sha256 {report["manifest_sha256"]}')


def cmd_split(args):
    src = Path(args.image)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    whole = hashlib.sha256()
    part_raw = int(args.part_bytes)
    total = src.stat().st_size
    index = 0
    with src.open('rb') as f:
        while True:
            offset = f.tell()
            chunk = f.read(part_raw)
            if not chunk:
                break
            whole.update(chunk)
            digest = hashlib.sha256(chunk).hexdigest()
            (outdir / f'part{index:02d}.raw').write_bytes(chunk)
            (outdir / f'part{index:02d}.json').write_text(json.dumps(
                {'index': index, 'raw_offset': offset, 'raw_bytes': len(chunk), 'raw_sha256': digest,
                 'file': f'part{index:02d}.raw.xz'}) + '\n')
            print(f'part{index:02d}: {len(chunk)} bytes @ {offset} sha256 {digest}', flush=True)
            index += 1
            if len(chunk) < part_raw:
                break
    meta = {'image_bytes': total, 'image_sha256': whole.hexdigest(), 'parts': index, 'part_raw_bytes': part_raw}
    (outdir / 'image.json').write_text(json.dumps(meta, indent=2) + '\n')
    print(json.dumps(meta, indent=2))


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest='cmd', required=True)
    t = sub.add_parser('tables')
    t.add_argument('--device', default='../UniXNU-uke')
    t.add_argument('--out', default='userdata-tables.json')
    k = sub.add_parser('pack')
    k.add_argument('--device', default='../UniXNU-uke')
    k.add_argument('--out', required=True)
    s = sub.add_parser('split')
    s.add_argument('--image', required=True)
    s.add_argument('--outdir', required=True)
    s.add_argument('--part-bytes', default='2000000000')
    a = p.parse_args()
    {'tables': cmd_tables, 'pack': cmd_pack, 'split': cmd_split}[a.cmd](a)


if __name__ == '__main__':
    main()
