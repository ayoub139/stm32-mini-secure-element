#!/usr/bin/python3
"""
Sign the Secure application image for the bootloader (secure boot, step 4b).

Usage:
    /usr/bin/python3 sign_firmware.py <private_key.pem> <Secure.bin> <Secure_signed.bin>

Image layout (offset 0 of the .bin = 0x08010000, see firmware_header.h):
    0x000  magic      uint32 little-endian  ┐
    0x004  size       uint32 little-endian  ├ signed
    0x008  version    uint32 little-endian  ┘
    0x00C  signature  64 bytes: r || s      → NOT signed (it is the result)
    0x04C  padding up to 0x200              → not signed
    0x200  vector table + code (size bytes) → signed

    signed data = image[0x000:0x00C] + image[0x200:]
    signature   = ECDSA P-256 over SHA-256(signed data)
"""

import sys
import hashlib
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

# must match Inc/firmware_header.h
FIRMWARE_MAGIC = 0x4D524946          # "FIRM" in memory (little-endian)
OFF_MAGIC      = 0x00
OFF_SIZE       = 0x04
OFF_VERSION    = 0x08
OFF_SIGNATURE  = 0x0C
SIGNATURE_LEN  = 64                  # r (32) || s (32)
HEADER_SIZE    = 0x200               # vector table starts here (512-aligned for VTOR)

COORD_LEN      = 32                  # P-256: r and s are 32 bytes each


def fail(message):
    """Fail closed: print why and stop, never write an output file."""
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def main():
    if len(sys.argv) != 4:
        fail(f"usage: {sys.argv[0]} <private_key.pem> <Secure.bin> <Secure_signed.bin>")

    key_path, in_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]

    # 1. read the image (bytearray = modifiable)
    with open(in_path, "rb") as f:
        image = bytearray(f.read())

    if len(image) <= HEADER_SIZE:
        fail(f"image too small ({len(image)} bytes): no code after the header")

    # 2. the header must be there (wrong file / wrong build -> refuse)
    magic = struct.unpack_from("<I", image, OFF_MAGIC)[0]
    if magic != FIRMWARE_MAGIC:
        fail(f"bad magic 0x{magic:08X} (expected 0x{FIRMWARE_MAGIC:08X})")

    # 3. size = everything after the header; written BEFORE hashing (it is signed)
    size = len(image) - HEADER_SIZE
    struct.pack_into("<I", image, OFF_SIZE, size)

    version = struct.unpack_from("<I", image, OFF_VERSION)[0]

    # 4. the signed bytes: magic|size|version + image from 0x200 (signature excluded)
    signed_data = bytes(image[OFF_MAGIC:OFF_SIGNATURE]) + bytes(image[HEADER_SIZE:])

    # 5. load the private key, refuse anything that is not P-256
    with open(key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) \
            or not isinstance(private_key.curve, ec.SECP256R1):
        fail("the key is not an ECDSA P-256 (prime256v1) private key")

    # 6. sign: sign() computes SHA-256 itself, then ECDSA; result is DER (70-72 bytes)
    der_signature = private_key.sign(signed_data, ec.ECDSA(hashes.SHA256()))

    # 7. check our own signature with the public key before writing anything
    private_key.public_key().verify(der_signature, signed_data, ec.ECDSA(hashes.SHA256()))

    # 8. DER -> raw r || s, 32 bytes each, BIG-endian (standard order for r and s,
    #    what mbedtls_mpi_read_binary expects) - unlike the little-endian header fields
    r, s = decode_dss_signature(der_signature)
    raw_signature = r.to_bytes(COORD_LEN, "big") + s.to_bytes(COORD_LEN, "big")
    image[OFF_SIGNATURE:OFF_SIGNATURE + SIGNATURE_LEN] = raw_signature

    # 9. write the signed image
    with open(out_path, "wb") as f:
        f.write(image)

    # 10. print what the bootloader should find (to compare with the board later)
    print(f"magic     = 0x{magic:08X}")
    print(f"size      = {size} (0x{size:X}) bytes after the header")
    print(f"version   = {version}")
    print(f"sha256    = {hashlib.sha256(signed_data).hexdigest()}")
    print(f"signature = {raw_signature.hex()}")
    print(f"written   : {out_path}")


if __name__ == "__main__":
    main()
