import argparse
import re


def _parse_version(text: str) -> tuple[int, int, int, int]:
    parts = [p for p in re.split(r"[.-]", text.strip()) if p]
    nums = [int(p) for p in parts[:4]]
    while len(nums) < 4:
        nums.append(0)
    return tuple(nums[:4])


def _format_version(nums: tuple[int, int, int, int]) -> str:
    return ".".join(str(n) for n in nums)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--product", required=True)
    parser.add_argument("--company", required=True)
    parser.add_argument("--filedesc", required=True)
    parser.add_argument("--internal", required=True)
    parser.add_argument("--original", required=True)
    parser.add_argument("--outfile", required=True)
    args = parser.parse_args()

    ver_nums = _parse_version(args.version)
    ver_str = _format_version(ver_nums)

    content = f"""# UTF-8\nVSVersionInfo(\n  ffi=FixedFileInfo(\n    filevers={ver_nums},\n    prodvers={ver_nums},\n    mask=0x3f,\n    flags=0x0,\n    OS=0x40004,\n    fileType=0x1,\n    subtype=0x0,\n    date=(0, 0)\n  ),\n  kids=[\n    StringFileInfo(\n      [\n        StringTable(\n          '040904B0',\n          [\n            StringStruct('CompanyName', '{args.company}'),\n            StringStruct('FileDescription', '{args.filedesc}'),\n            StringStruct('FileVersion', '{ver_str}'),\n            StringStruct('InternalName', '{args.internal}'),\n            StringStruct('OriginalFilename', '{args.original}'),\n            StringStruct('ProductName', '{args.product}'),\n            StringStruct('ProductVersion', '{ver_str}'),\n          ]\n        )\n      ]\n    ),\n    VarFileInfo([VarStruct('Translation', [1033, 1200])])\n  ]\n)\n"""

    with open(args.outfile, "w", encoding="ascii") as f:
        f.write(content)

    print(f"Wrote version file to {args.outfile}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
