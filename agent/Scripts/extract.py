#!/usr/bin/env python3
"""
extract.py: Extrait le shellcode brut de la section .text du PE Xayah.

Usage :
    python3 Scripts/extract.py -f Bin/Xayah.x64.exe -o Bin/Xayah.x64.bin
"""
import pefile
import argparse
import sys

ENDTAG = b"ENDOFCODE"

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Extracts shellcode from Xayah PE.")
    parser.add_argument("-f", required=True, help="PE source path")
    parser.add_argument("-o", required=True, help="Output raw binary path")
    args = parser.parse_args()

    try:
        pe   = pefile.PE(args.f)
        data = pe.sections[0].get_data()
    except Exception as e:
        print(f"[!] Failed to parse PE: {e}", file=sys.stderr)
        sys.exit(1)

    idx = data.find(ENDTAG)
    if idx == -1:
        print("[!] End-of-code tag not found", file=sys.stderr)
        sys.exit(1)

    # Include ENDOFCODE so runtime LocateImage (sleep obfuscation) can find it
    sc = data[: idx + len(ENDTAG)]
    with open(args.o, "wb") as f:
        f.write(sc)

    print(f"[+] Shellcode extracted : {len(sc)} bytes → {args.o}")
