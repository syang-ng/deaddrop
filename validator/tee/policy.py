"""Derive the verifier's measurement policy from published inputs.

MRTD, RTMR1 and RTMR2 come from the dstack OS image release, following
dstack-mr (dstack/dstack-mr in the dstack repository, v0.6.5):

  * MRTD is the image's published reference for the chosen add-pages mode
    (measurement.tdx.cbor).
  * RTMR1 replays the kernel's Authenticode SHA-384, which this script
    recomputes from bzImage, followed by OVMF's four fixed boot events.
  * RTMR2 replays the kernel command line (UTF-16LE, NUL-terminated, with
    OVMF's " initrd=initrd" suffix) and the initrd's SHA-384.

The image is accepted only if SHA-256 of its sha256sum.txt equals the expected
OS image hash and every listed file matches. The compose hash is SHA-256 of the
app-compose document in compact sorted-key JSON, after checking that its Docker
Compose file is exactly the rendered file.

RTMR0 measures the virtual hardware (TD HOB and QEMU's ACPI tables for the VM
shape), which this script does not reproduce. It must be supplied with --rt-mr0
from an independent computation such as dstack-mr; its source is recorded.
"""

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

from protocol import parse_json, require_hex

ADD_PAGES = {"two-pass": "two_pass", "single-pass": "single_pass"}
CMDLINE_SUFFIX = " initrd=initrd"
RTMR1_EVENTS = (b"Calling EFI Application from Boot Option", b"\x00\x00\x00\x00",
                b"Exit Boot Services Invocation", b"Exit Boot Services Returned with Success")


def cbor(data):
    """Decode the CBOR subset used by measurement.tdx.cbor."""

    def item(pos):
        major, info = data[pos] >> 5, data[pos] & 31
        pos += 1
        if info < 24:
            value = info
        elif info in (24, 25, 26, 27):
            size = 1 << (info - 24)
            value = int.from_bytes(data[pos:pos + size], "big")
            pos += size
        else:
            raise ValueError("unsupported CBOR length")
        if major == 0:
            return value, pos
        if major in (2, 3):
            raw = data[pos:pos + value]
            return (raw if major == 2 else raw.decode()), pos + value
        if major == 4:
            out = []
            for _ in range(value):
                element, pos = item(pos)
                out.append(element)
            return out, pos
        if major == 5:
            out = {}
            for _ in range(value):
                key, pos = item(pos)
                out[key], pos = item(pos)
            return out, pos
        if major == 7 and info in (20, 21):
            return info == 21, pos
        raise ValueError("unsupported CBOR item")

    value, end = item(0)
    if end != len(data):
        raise ValueError("trailing CBOR data")
    return value


def authenticode_sha384(data):
    """PE/COFF Authenticode SHA-384, as dstack-mr computes it for the kernel."""
    def u16(at):
        return struct.unpack_from("<H", data, at)[0]

    def u32(at):
        return struct.unpack_from("<I", data, at)[0]

    pe = u32(0x3C)
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("invalid PE signature")
    coff = pe + 4
    optional = coff + 20
    checksum = optional + 64
    directories = optional + (112 if u16(optional) == 0x20B else 96)
    cert_dir = directories + 4 * 8
    headers = u32(optional + 60)
    if not cert_dir + 8 <= headers <= len(data):
        raise ValueError("malformed PE headers")
    digest = hashlib.sha384()
    digest.update(data[:checksum])
    digest.update(data[checksum + 4:cert_dir])
    digest.update(data[cert_dir + 8:headers])
    hashed = headers
    table = optional + u16(coff + 16)
    sections = []
    for index in range(u16(coff + 2)):
        entry = table + index * 40
        size, offset = u32(entry + 16), u32(entry + 20)
        if size:
            sections.append((offset, size))
    for offset, size in sorted(sections):
        digest.update(data[offset:offset + size])
        hashed += size
    cert_addr, cert_size = u32(cert_dir), u32(cert_dir + 4)
    if cert_addr and cert_size and len(data) > hashed:
        trailing = len(data) - hashed
        if trailing > cert_size:
            digest.update(data[hashed:hashed + trailing - cert_size])
    if len(data) % 8:
        digest.update(bytes(8 - len(data) % 8))
    return digest.digest()


def replay(digests):
    register = bytes(48)
    for digest in digests:
        register = hashlib.sha384(register + digest).digest()
    return register


def os_measurements(image_dir, os_image_hash, add_pages):
    listing = (image_dir / "sha256sum.txt").read_bytes()
    if hashlib.sha256(listing).hexdigest() != os_image_hash:
        raise ValueError("sha256sum.txt does not match the expected OS image hash")
    for line in listing.decode().splitlines():
        checksum, name = line.split()
        if hashlib.sha256((image_dir / name).read_bytes()).hexdigest() != checksum:
            raise ValueError(f"image file digest mismatch: {name}")
    metadata = parse_json((image_dir / "metadata.json").read_bytes())
    if metadata.get("is_dev") or not metadata.get("kernel_header_normalized"):
        raise ValueError("expected a production image with a normalized kernel setup header")
    reference = cbor((image_dir / "measurement.tdx.cbor").read_bytes())
    image = reference["image"]
    kernel = authenticode_sha384((image_dir / metadata["kernel"]).read_bytes())
    initrd = hashlib.sha384((image_dir / metadata["initrd"]).read_bytes()).digest()
    if (image["cmdline"] != metadata["cmdline"] or image["kernel_authenticode"] != kernel
            or image["initrd_sha384"] != initrd or not image["kernel_header_normalized"]):
        raise ValueError("measurement.tdx.cbor disagrees with the image files")
    cmdline = (metadata["cmdline"] + CMDLINE_SUFFIX).encode("utf-16-le") + b"\0\0"
    return {
        "mr_td": reference["tdvf"]["mrtd"][ADD_PAGES[add_pages]].hex(),
        "rt_mr1": replay([kernel, *(hashlib.sha384(e).digest() for e in RTMR1_EVENTS)]).hex(),
        "rt_mr2": replay([hashlib.sha384(cmdline).digest(), initrd]).hex(),
    }


def compose_hash(app_compose_path, compose_path):
    app_compose = parse_json(app_compose_path.read_bytes())
    if app_compose.get("docker_compose_file") != compose_path.read_text():
        raise ValueError("app-compose does not contain the rendered Compose file")
    if app_compose.get("pre_launch_script"):
        raise ValueError("app-compose contains a pre-launch script")
    encoded = json.dumps(app_compose, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image-dir", type=Path, required=True,
                        help="unpacked dstack OS image release")
    parser.add_argument("--os-image-hash", required=True)
    parser.add_argument("--add-pages", choices=ADD_PAGES, required=True)
    parser.add_argument("--app-compose", type=Path, required=True,
                        help="the deployed app-compose JSON")
    parser.add_argument("--compose", type=Path, required=True,
                        help="the rendered Compose file that was deployed")
    parser.add_argument("--rt-mr0", required=True)
    parser.add_argument("--rt-mr0-source", required=True,
                        help="how --rt-mr0 was obtained, recorded on stderr")
    args = parser.parse_args()
    require_hex(args.os_image_hash, 32, "--os-image-hash")
    require_hex(args.rt_mr0, 48, "--rt-mr0")
    policy = os_measurements(args.image_dir, args.os_image_hash, args.add_pages)
    policy["rt_mr0"] = args.rt_mr0
    policy["compose_hash"] = compose_hash(args.app_compose, args.compose)
    print(json.dumps(policy, indent=2, sort_keys=True))
    print(f"rt_mr0 source: {args.rt_mr0_source}", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as error:
        sys.exit(f"policy derivation failed: {error}")
