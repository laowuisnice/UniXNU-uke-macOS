#!/usr/bin/env python3
"""Assemble the small payload inputs for the uke macOS 27.3 payload on the runner.

  1. root-policies.bin  VROOTB01 bundle of the three 544-byte signed policy headers (pinned by
                        scripts/policies/26C5035r/*/verification.json and board.toml [root])
  2. trust.bundle       Static + System + App trust modules from the IPSW (byte for byte), plus an
                        owner module (UNIXNUUPDTRTRUST) carrying the CDHash of NativeAdrenoMetalV2
  3. gpuaddon.bin       NGPUADD2 with GPUBundles/NativeAdrenoMetalV2.bundle/*

usage: build_payload_inputs.py --device ../UniXNU-uke --ipsw-cache out/ipsw/26C5035r \
           --out ../in --bundle <NativeAdrenoMetalV2.bundle dir> [--cdhash HEX]
"""
import argparse
import hashlib
import json
import struct
import tomllib
import uuid
import zlib
from pathlib import Path

BUILD = '26C5035r'
POLICY_NAMES = ('OS', 'SystemOS', 'App')
TRUST_FILES = {'OS': '141-22233-021.dmg.aea.trustcache',
               'SystemOS': '141-22145-021.dmg.aea.trustcache',
               'App': '141-22106-021.dmg.trustcache'}
OWNER_UUID = b'UNIXNUUPDTRTRUST'
ADDON_PREFIX = 'GPUBundles/NativeAdrenoMetalV2.bundle/'


def build_root_policies(device, board, out_path):
    root = board['root']
    poli = device / 'scripts/policies' / BUILD
    key = (poli / POLICY_NAMES[0] / 'trusted-key.bin').read_bytes()
    if len(key) != 395:
        raise SystemExit(f'trusted-key.bin is {len(key)} bytes, expected 395')
    key_sha = hashlib.sha256(key).hexdigest()
    manifests = []
    for name in POLICY_NAMES:
        d = poli / name
        verification = json.loads((d / 'verification.json').read_text())
        digest = root[f'{name.lower()}_image_sha256']
        identity = root[f'{name.lower()}_volume_uuid'].upper()
        if (verification['image_sha256'] != digest or verification['volume_uuid'] != identity
                or verification['trusted_key_sha256'] != key_sha):
            raise SystemExit(f'{name}: verification.json does not match board.toml [root]')
        if (d / 'trusted-key.bin').read_bytes() != key:
            raise SystemExit(f'{name}: trusted-key.bin differs between windows')
        header = (d / 'manifest.header.bin').read_bytes()
        if header[:8] != b'VROOT01\0' or len(header) != 544 or header[56:88].hex() != digest:
            raise SystemExit(f'{name}: manifest.header.bin does not describe the pinned image')
        manifests.append(header)
    cursor, table = 32 + 16 * len(manifests), bytearray()
    for data in manifests:
        table += struct.pack('<QQ', cursor, len(data))
        cursor += len(data)
    bundle = struct.pack('<8sQQQ', b'VROOTB01', 1, len(manifests), cursor) + bytes(table) + b''.join(manifests)
    out_path.write_bytes(bundle)
    print(f'root-policies.bin: {len(bundle)} bytes sha256 {hashlib.sha256(bundle).hexdigest()}')


def der(data, at):
    tag, size = data[at:at + 2]
    at += 2
    if size & 128:
        n = size & 127
        size = int.from_bytes(data[at:at + n], 'big')
        at += n
    if at + size > len(data):
        raise SystemExit('DER exceeds input')
    return tag, data[at:at + size], at + size


def trust_module(path):
    data = Path(path).read_bytes()
    if data[:1] == b'\x30':
        _tag, seq, _end = der(data, 0)
        fields, at = [], 0
        while at < len(seq):
            kind, value, at = der(seq, at)
            fields.append((kind, value))
        if fields[0][1] != b'IM4P' or fields[3][0] != 4:
            raise SystemExit(f'{path}: not an IM4P')
        data = fields[3][1]
    version, = struct.unpack_from('<I', data)
    count, = struct.unpack_from('<I', data, 20)
    if version != 2 or len(data) != 24 + count * 24:
        raise SystemExit(f'{path}: not an exact version-2 trust module (version {version}, {len(data)} bytes)')
    return data, count


def build_trust_bundle(cache, out_path, cdhash):
    mods = []
    for name in POLICY_NAMES:
        data, count = trust_module(cache / TRUST_FILES[name])
        mods.append(data)
        print(f'trust module {name}: {count} entries, sha256 {hashlib.sha256(data).hexdigest()}')
    entries = sorted({bytes.fromhex(h) for h in cdhash.split(',') if h.strip()})
    for entry in entries:
        if len(entry) != 20:
            raise SystemExit('cdhash must be 20 bytes (40 hex)')
    if entries:
        # Same as scripts/trust-append-module.py: one version-2 module appended after the original Apple modules.
        ident = uuid.uuid5(uuid.NAMESPACE_URL, 'org.unixnu.owner:' + ''.join(h.hex() for h in entries)).bytes
        mods.append(struct.pack('<I16sI', 2, ident, len(entries))
                    + b''.join(h + bytes([2, 0, 0, 0]) for h in entries))
        print(f'owner trust module: {len(entries)} entries ' + ','.join(h.hex() for h in entries))
    header_len = (4 + 4 * len(mods) + 7) & ~7
    offsets, cursor = [], header_len
    for m in mods:
        offsets.append(cursor)
        cursor += (len(m) + 7) & ~7
    out = bytearray(struct.pack(f'<I{len(mods)}I', len(mods), *offsets))
    out += bytes(header_len - len(out))
    for m in mods:
        out += m + bytes(((len(m) + 7) & ~7) - len(m))
    out_path.write_bytes(bytes(out))
    print(f'trust.bundle: {len(out)} bytes, {len(mods)} modules, sha256 {hashlib.sha256(out).hexdigest()}')


def build_gpuaddon(bundle_dir, out_path):
    files = []
    for p in sorted(x for x in bundle_dir.rglob('*') if x.is_file() and not x.is_symlink()):
        rel = p.relative_to(bundle_dir).as_posix()
        mode = 0o755 if p.name == 'NativeAdrenoMetalV2' else 0o644
        files.append((ADDON_PREFIX + rel, mode, p.read_bytes()))
    if not any(name == ADDON_PREFIX + 'Contents/MacOS/NativeAdrenoMetalV2' for name, _, _ in files):
        raise SystemExit(f'{bundle_dir}: NativeAdrenoMetalV2 executable missing')
    body = bytearray()
    for name, mode, data in files:
        encoded = name.encode() + b'\0'
        if len(encoded) > 160:
            raise SystemExit('addon path too long: ' + name)
        packed = zlib.compress(data, 9)
        body += struct.pack('<IIQQ', len(encoded), mode, len(data), len(packed))
        body += encoded + bytes((-len(encoded)) % 8) + packed + bytes((-len(packed)) % 8)
    blob = b'NGPUADD2' + struct.pack('<IIQ', len(files), 0, 24 + len(body)) + bytes(body)
    out_path.write_bytes(blob)
    print(f'gpuaddon.bin: {len(files)} files, {len(blob)} bytes, sha256 {hashlib.sha256(blob).hexdigest()}')
    for name, mode, data in files:
        print(f'  {mode:o} {len(data):>10} {name}')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--device', type=Path, required=True)
    p.add_argument('--ipsw-cache', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--bundle', type=Path)
    p.add_argument('--addon', type=Path, help='ready-made NGPUADD2 blob (gpuaddon-macos27.bin); skips packing --bundle')
    p.add_argument('--cdhash', default='', help='one or more comma-separated CDHashes for the owner trust module')
    a = p.parse_args()
    if a.addon is None and a.bundle is None:
        raise SystemExit('pass --bundle DIR (pack it) or --addon FILE (use a ready addon blob)')
    board = tomllib.loads((a.device / 'board.toml').read_text(encoding='utf-8'))
    a.out.mkdir(parents=True, exist_ok=True)
    build_root_policies(a.device, board, a.out / 'root-policies.bin')
    build_trust_bundle(a.ipsw_cache, a.out / 'trust.bundle', a.cdhash)
    if a.addon is not None:
        blob = a.addon.read_bytes()
        if blob[:8] != b'NGPUADD2':
            raise SystemExit(f'{a.addon}: not a NGPUADD2 blob')
        (a.out / 'gpuaddon.bin').write_bytes(blob)
        print(f'gpuaddon.bin: copied {a.addon.name} ({len(blob)} bytes, sha256 {hashlib.sha256(blob).hexdigest()})')
    else:
        build_gpuaddon(a.bundle, a.out / 'gpuaddon.bin')


if __name__ == '__main__':
    main()
