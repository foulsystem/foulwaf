# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Counts the SecLang features used by CRS rules and extracts the @rx patterns.
# Usage: python3 crs_inventory.py <coreruleset checkout>; writes crs_rx.txt.
import re, glob, collections, shlex, sys

root = sys.argv[1]
files = sorted(glob.glob(f"{root}/rules/*.conf"))

def logical_lines(path):
    buf = ""
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if not buf and line.lstrip().startswith("#"):
            continue
        if line.endswith("\\"):
            buf += line[:-1]
            continue
        buf += line
        if buf.strip():
            yield buf.strip()
        buf = ""

def split_actions(s):
    out, cur, q = [], "", False
    for c in s:
        if c == "'":
            q = not q
        if c == "," and not q:
            out.append(cur.strip()); cur = ""
        else:
            cur += c
    if cur.strip():
        out.append(cur.strip())
    return out

C = collections.defaultdict(collections.Counter)
rx_patterns = []
for f in files:
    for l in logical_lines(f):
        try:
            toks = shlex.split(l, posix=True)
        except ValueError:
            toks = l.split()
        d = toks[0]
        C["directive"][d] += 1
        acts = None
        if d == "SecRule":
            vars_, op, acts = toks[1], toks[2], (toks[3] if len(toks) > 3 else "")
            for v in vars_.split("|"):
                base = re.sub(r"^[!&]+", "", v).split(":")[0]
                C["variable"][base] += 1
                if v.startswith("&"): C["var_mod"]["&count"] += 1
                if v.startswith("!"): C["var_mod"]["!exclusion"] += 1
                if ":/" in v: C["var_mod"]["regex_key"] += 1
            m = re.match(r"^(!?)@(\w+)\s?(.*)$", op, re.S)
            if m:
                C["operator"][m.group(2)] += 1
                if m.group(1): C["op_mod"]["negated"] += 1
                if m.group(2) == "rx": rx_patterns.append((f, m.group(3)))
                if "%{" in m.group(3): C["op_mod"]["macro_in_arg"] += 1
            else:
                C["operator"]["rx(implicit)"] += 1
        elif d in ("SecAction",):
            acts = toks[1]
        if acts:
            for a in split_actions(acts):
                k, _, v = a.partition(":")
                C["action"][k] += 1
                if k == "t": C["transformation"][v] += 1
                if k == "ctl": C["ctl"][v.split("=")[0]] += 1
                if k == "setvar":
                    v = v.strip("'")
                    op = "delete" if v.startswith("!") else "=+" if "=+" in v else "=-" if "=-" in v else "=" if "=" in v else "flag"
                    C["setvar_op"][op] += 1
                    C["setvar_coll"][v.lstrip("!").split(".")[0].lower()] += 1
                for mac in re.findall(r"%\{([^}]+)\}", v):
                    C["macro"][re.sub(r"^(tx)\..*", r"\1.*", mac.lower())] += 1

for k, cnt in C.items():
    print(f"== {k} ({sum(cnt.values())} uses, {len(cnt)} distinct)")
    print("   " + ", ".join(f"{a}={b}" for a, b in cnt.most_common()))

with open("crs_rx.txt", "w") as out:
    for f, p in rx_patterns:
        out.write(p.replace("\n", "\\n") + "\n")
print(f"wrote {len(rx_patterns)} rx patterns")
