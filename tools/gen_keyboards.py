#!/usr/bin/env python3
"""Emit src/pcfg_keyboard_tables.c from xkeyboard-config.

The layout database and the keysym names come from the machine, so both have to be there.

    Debian, Ubuntu   apt-get install xkb-data x11proto-dev
                     python3 tools/gen_keyboards.py /usr/share/X11/xkb/symbols \
                         /usr/include/X11/keysymdef.h > src/pcfg_keyboard_tables.c

    macOS            brew install xkeyboard-config xorgproto
                     python3 tools/gen_keyboards.py /opt/homebrew/share/X11/xkb/symbols \
                         /opt/homebrew/opt/xorgproto/include/X11/keysymdef.h \
                         > src/pcfg_keyboard_tables.c

The two do not ship the same version, and it matters less than it looks: measured on
xkb-data 2.41 against Homebrew's xkeyboard-config 2.48 - seven releases apart, different
operating systems, 138 symbol files against 142 - the table this writes is byte-identical.
The thirty-six layouts named below are national and settled, and the files the two versions
disagree about are not among them.

That is a measurement rather than a guarantee, which is why the workflow pins the package it
installs. When the pin stops installing, that is the notice the database moved: bump it,
regenerate, and read the diff.

The physical place of a key is in its xkb name - <AE01> is the digit row, <AD01> the row
below it, and the number is the column - so the geometry comes from the database the X
server itself uses rather than from a transcription. Only the unshifted and shifted levels
are read: a walk is typed with at most Shift, and AltGr is a third hand.
"""
import os, re, sys

SYM = sys.argv[1] if len(sys.argv) > 1 else "/usr/share/X11/xkb/symbols"
KSD = sys.argv[2] if len(sys.argv) > 2 else "/usr/include/X11/keysymdef.h"

WANT = [
 ("qwerty-us","us",None), ("qwerty-uk","gb",None), ("dvorak","us","dvorak"), ("colemak","us","colemak"),
 ("qwertz-de","de",None), ("azerty-fr","fr",None), ("qwerty-es","es",None), ("qwerty-pt","pt",None),
 ("qwerty-it","it",None), ("qwerty-nl","nl",None), ("azerty-be","be",None),
 ("qwertz-ch","ch","de"), ("azerty-ch","ch","fr"),
 ("qwerty-dk","dk",None), ("qwerty-fi","fi",None), ("qwerty-se","se",None),
 ("qwerty-no","no",None), ("qwerty-is","is",None),
 ("qwertz-pl","pl",None), ("qwertz-cz","cz",None), ("qwertz-sk","sk",None), ("qwertz-hu","hu",None),
 ("qwerty-ro","ro",None), ("qwertz-hr","hr",None), ("qwertz-si","si",None),
 ("bds-bg","bg",None), ("greek-gr","gr",None),
 ("jcuken-ru","ru",None), ("jcuken-ua","ua",None), ("jcuken-by","by",None),
 ("qwerty-tr","tr",None), ("qwerty-br","br",None),
 ("qwerty-lt","lt",None), ("qwerty-lv","lv",None), ("qwerty-ee","ee",None), ("jis-jp","jp",None),
]

def keysym_table():
    """name -> codepoint. The keysym value is not the codepoint: gbreve is 0x02bb and
    U+011F. The U+ in the comment is what to read, and a value below 0x100 is its own
    codepoint by the keysym rule."""
    out = {}
    pat = re.compile(r'^#define\s+XK_(\S+)\s+(0x[0-9a-fA-F]+)\s*(?:/\*\s*U\+([0-9A-Fa-f]{4,6}))?')
    for line in open(KSD, encoding="utf-8", errors="replace"):
        m = pat.match(line)
        if not m: continue
        name, val, uni = m.group(1), int(m.group(2), 16), m.group(3)
        if uni is not None: out[name] = int(uni, 16)
        elif val < 0x100:   out[name] = val
    return out

KS = keysym_table()

def cp_of(sym):
    sym = sym.strip()
    if sym in ("", "none", "NoSymbol", "VoidSymbol", "any"): return None
    m = re.fullmatch(r'U([0-9A-Fa-f]{4,6})', sym)
    if m: return int(m.group(1), 16)
    m = re.fullmatch(r'0x100([0-9A-Fa-f]{4})', sym)
    if m: return int(m.group(1), 16)
    if sym.startswith("dead_"): return None   # types nothing on its own
    return KS.get(sym)

KEY = re.compile(r'key\s*<([A-Z0-9]+)>\s*\{(.*?)\}\s*;', re.S)
INC = re.compile(r'include\s+"([^"]+)"')
BLOCK_HEAD = re.compile(r'xkb_symbols\s+"([^"]+)"\s*\{')

def blocks(fname):
    p = os.path.join(SYM, fname)
    if not os.path.isfile(p): return {}
    txt = re.sub(r'//[^\n]*', '', open(p, encoding="utf-8", errors="replace").read())
    # Brace counting, not a regex: a file may close a key with "};" on a line of its own,
    # and a non-greedy match ends the block there - Greek came out as fourteen keys.
    out = {}
    for mh in BLOCK_HEAD.finditer(txt):
        i, depth = mh.end(), 1
        while (i < len(txt)) and (depth > 0):
            if   txt[i] == '{': depth += 1
            elif txt[i] == '}': depth -= 1
            i += 1
        out[mh.group(1)] = txt[mh.end():i-1]
    return out

# xkb has two spellings for "leave this level as it was", and a file uses whichever its author
# preferred. Honouring only "any" cost the Greek layout its epsilon: symbols/gr writes
# NoSymbol where symbols/de writes any, so a redefinition that only sets AltGr blanked the two
# levels a walk reads and the key came out as a gap.
KEEP = ("any", "NoSymbol", "VoidSymbol")

def merge_key(prev, syms):
    """One key's levels laid over what was there."""
    if prev is None: return list(syms)
    out = list(syms)
    for n in range(len(out)):
        if (out[n] in KEEP) and (n < len(prev)): out[n] = prev[n]
    out.extend(prev[len(out):])
    return out

def resolve(fname, variant=None, stack=None, cache=None):
    # `stack` breaks include cycles; `cache` remembers what a file resolved to.  One set did
    # both, so the second include of a file already pulled in on a different branch returned
    # {} instead of its keys - a layout reaching `latin` through two paths silently lost the
    # keys the second one was there to lay down, with nothing saying so.
    if stack is None: stack = set()
    if cache is None: cache = {}
    key = (fname, variant)
    if key in cache: return dict(cache[key])
    if key in stack: return {}
    stack.add(key)
    bs = blocks(fname)
    if not bs:
        stack.discard(key)
        cache[key] = {}
        return {}
    if variant is None or variant not in bs:
        variant = "basic" if "basic" in bs else next(iter(bs))
    body, keys = bs[variant], {}
    for inc in INC.findall(body):
        m = re.fullmatch(r'([^()]+)(?:\(([^()]+)\))?', inc.strip())
        if not m: continue
        for kn, syms in resolve(m.group(1), m.group(2), stack, cache).items():
            keys[kn] = merge_key(keys.get(kn), syms)
    for kn, kbody in KEY.findall(body):
        # "type[group1] = "..."" may sit before the symbol list, and its bracket is not the
        # one wanted: it swallowed the Turkish dotless i.
        inner = re.sub(r'type\s*\[[^\]]*\]\s*=\s*"[^"]*"\s*,?', '', kbody)
        i = inner.find('[')
        if i < 0: continue
        j = inner.find(']', i)
        keys[kn] = merge_key(keys.get(kn), [s.strip() for s in inner[i+1:j].split(',')])
    stack.discard(key)
    cache[key] = keys
    return dict(keys)

ROWS  = {"AE": 0, "AD": 1, "AC": 2, "AB": 3}
EXTRA = {"TLDE": ("AE", 0), "BKSL": ("AC", 12), "LSGT": ("AB", 0)}

def rows_of(fname, variant=None):
    grid = {}
    for kn, syms in resolve(fname, variant).items():
        if kn in EXTRA: band, col = EXTRA[kn]
        elif len(kn) == 4 and kn[:2] in ROWS and kn[2:].isdigit(): band, col = kn[:2], int(kn[2:])
        else: continue
        grid[(ROWS[band], col)] = (cp_of(syms[0]) if syms else None,
                                   cp_of(syms[1]) if len(syms) > 1 else None)
    return grid

def render(grid):
    out = []
    for r in range(4):
        cols = sorted(c for (rr, c) in grid if rr == r)
        if not cols: out.append((None, None)); continue
        # From column zero, not from the first key this row happens to have. A row that
        # started at its own origin put q at index 0 under the backtick instead of under
        # the 1, and the turn count of "1qaz" came out as one where it is none.
        plain, shift = [], []
        for c in range(0, max(cols) + 1):
            p, s = grid.get((r, c), (None, None))
            plain.append(chr(p) if p else "\x01")
            shift.append(chr(s) if s else "\x01")
        out.append(("".join(plain).rstrip("\x01"), "".join(shift).rstrip("\x01")))
    return out

HEXDIGITS = "0123456789abcdefABCDEF"

def cstr(s):
    """A C string literal. A hex escape in C eats every hex digit that follows it, so
    "\\x01" before a "1" becomes one enormous escape and the compiler refuses it: the
    literal is closed and reopened there instead."""
    if s is None: return "NULL"
    out, hexlast = [], False
    for ch in s:
        if ch == "\x01":
            out.append("\\x01"); hexlast = True; continue
        esc = None
        if   ch == '"':  esc = '\\"'
        elif ch == "\\": esc = "\\\\"
        elif 0x20 <= ord(ch) < 0x7f: esc = ch
        if esc is not None:
            if hexlast and (ch in HEXDIGITS): out.append('" "')
            out.append(esc); hexlast = False
        else:
            out.extend("\\x%02x" % b for b in ch.encode("utf-8")); hexlast = True
    return '"' + "".join(out) + '"'

rows_by, allcp = {}, set()
for name, f, v in WANT:
    rows_by[name] = render(rows_of(f, v))
    for p, s in rows_by[name]:
        for t in (p, s):
            if t: allcp.update(ord(ch) for ch in t if ch != "\x01")

print("""/*
 * Author......: Gabriele "matrix" Gristina
 * License.....: MIT
 *
 * Keyboard layouts, generated by tools/gen_keyboards.py from xkeyboard-config. Do not edit.
 *
 * A key that types nothing on its own - a dead key, where a layout keeps its accents - is
 * written as the gap byte. It holds its column so the keys to its right do not slide left
 * and look adjacent to things they do not touch, and it can neither begin nor continue a
 * walk.
 */

#include "pcfg_common.h"
""")
print("const int pcfg_kb_layout_cnt = %d;" % len(WANT))
print("const int pcfg_kb_key_cnt    = %d; /* distinct codepoints over every layout */" % len(allcp))
print()
print("const pcfg_kb_layout_t pcfg_kb_layouts[] = {")
for name, f, v in WANT:
    print("  /* xkb %s */" % (f + ("(%s)" % v if v else "")))
    print("  { \"%s\", {" % name)
    for p, s in rows_by[name]:
        print("      { %s," % cstr(p))
        print("        %s }," % cstr(s))
    print("      { NULL, NULL } } },")
print("};")
