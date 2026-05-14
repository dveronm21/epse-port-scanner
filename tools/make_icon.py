import binascii
import struct
import sys
import zlib


def _png_bytes(width: int, height: int, rgba: tuple[int, int, int, int]) -> bytes:
    row = b"\x00" + bytes(rgba) * width
    raw = row * height

    def chunk(chunk_type: bytes, data: bytes) -> bytes:
        length = struct.pack("!I", len(data))
        crc = struct.pack("!I", binascii.crc32(chunk_type + data) & 0xFFFFFFFF)
        return length + chunk_type + data + crc

    ihdr = struct.pack("!IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw, 9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )


def _ico_bytes(png: bytes, width: int, height: int) -> bytes:
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack(
        "<BBBBHHII",
        width,
        height,
        0,
        0,
        1,
        32,
        len(png),
        6 + 16,
    )
    return header + entry + png


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: make_icon.py <output.ico>")
        return 2

    output = sys.argv[1]
    width = 64
    height = 64
    rgba = (40, 120, 90, 255)

    png = _png_bytes(width, height, rgba)
    ico = _ico_bytes(png, width, height)

    with open(output, "wb") as f:
        f.write(ico)

    print(f"Wrote icon to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
