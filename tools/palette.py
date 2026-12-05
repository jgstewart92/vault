#!/usr/bin/env python3
"""palette.py [--check] [PALETTE_JSON]: vault's colors on every platform, generated from one palette file
(PALETTE_JSON, default peers/palette.json: its standard's name and the values), so no platform carries a copied value:
Android's Palette.java and res/values/palette.xml, the iPhone's Shared/Palette.h, the extension's palette.css (each
role a CSS variable --palette-ROLE). --check writes nothing and fails when a generated file differs from what the
palette makes (the palette changed: run it without --check)."""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def outputs(pal):
    std, vals = pal["standard"], pal["values"]
    head = f"Generated from palette.json ({std}) by tools/palette.py. Do not edit: run python3 tools/palette.py."
    rgb = {k: v.lstrip("#").upper() for k, v in vals.items()}
    for k, v in rgb.items():
        if len(v) != 6 or any(c not in "0123456789ABCDEF" for c in v):
            sys.exit(f"palette.py: {k} = {vals[k]!r} is not #RRGGBB")
    java = [f"package org.jste.vault;", "", f"/** {head} */", "final class Palette {", "    private Palette() {}",
            f'    static final String STANDARD = "{std}";']
    java += [f"    static final int {k.upper()} = 0xFF{v};" for k, v in rgb.items()]
    java += ["}"]
    xml = ['<?xml version="1.0" encoding="utf-8"?>', f"<!-- {head} -->", "<resources>"]
    xml += [f'    <color name="{k}">#{v}</color>' for k, v in rgb.items()]
    xml += ["</resources>"]
    h = [f"/* {head} */", "#ifndef VAULT_PALETTE_H", "#define VAULT_PALETTE_H", f'#define GUI_STANDARD "{std}"']
    h += [f"#define GUI_{k.upper()} 0x{v}u" for k, v in rgb.items()]
    h += ["#endif"]
    css = [f"/* {head} */", ":root {"] + [f"  --palette-{k.replace('_', '-')}: #{v};" for k, v in rgb.items()] + ["}"]
    return {
        "android/src/org/jste/vault/Palette.java": "\n".join(java) + "\n",
        "android/res/values/palette.xml": "\n".join(xml) + "\n",
        "ios/Shared/Palette.h": "\n".join(h) + "\n",
        "firefox/palette.css": "\n".join(css) + "\n",
    }


def main():
    args = sys.argv[1:]
    check = "--check" in args
    args = [a for a in args if a != "--check"]
    src = args[0] if args else os.path.join(ROOT, "peers", "palette.json")
    with open(src, encoding="utf-8") as f:
        made = outputs(json.load(f))
    stale = 0
    for rel, text in made.items():
        path = os.path.join(ROOT, rel)
        try:
            with open(path, encoding="utf-8") as f:
                now = f.read()
        except FileNotFoundError:
            now = None
        if now == text:
            continue
        if check:
            print(f"palette FAIL {rel} is not what {src} makes: run python3 tools/palette.py")
            stale += 1
        else:
            with open(path + ".new", "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(path + ".new", path)
            print(f"palette wrote {rel}")
    if check:
        if stale:
            sys.exit(1)
        print(f"palette PASS {len(made)} generated files match {src}")


main()
