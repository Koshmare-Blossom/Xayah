#!/usr/bin/env python3
"""Extract raw PIC from PE .text up to ENDOFCODE."""
import pefile
import argparse
import sys

ENDTAG = b"ENDOFCODE"

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("-f", required=True)
    ap.add_argument("-o", required=True)
    args = ap.parse_args()

    pe = pefile.PE(args.f)
    data = pe.sections[0].get_data()
    idx = data.find(ENDTAG)
    if idx < 0:
        print("[!] ENDOFCODE not found", file=sys.stderr)
        sys.exit(1)
    sc = data[: idx + len(ENDTAG)]
    open(args.o, "wb").write(sc)
    print(f"[+] {len(sc)} bytes -> {args.o}")
