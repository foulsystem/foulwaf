# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Builds corpus.hex: CRS regression payloads plus libinjection's test corpora.
# Usage: python3 corpus.py <coreruleset checkout> <libinjection checkout>  (needs pyyaml)
import glob, os, re, sys, urllib.parse, yaml

crs, linj = sys.argv[1], sys.argv[2]

out = set()
def add(b):
    if isinstance(b, str):
        b = b.encode("utf-8", "surrogateescape")
    if b:
        out.add(b)

def add_form(s):
    add(s)
    for part in re.split(r"[&;]", s):
        k, _, v = part.partition("=")
        for x in (k, v):
            add(x)
            add(urllib.parse.unquote_plus(x))

for f in glob.glob(f"{crs}/tests/regression/tests/**/*.yaml", recursive=True):
    try:
        doc = yaml.safe_load(open(f, encoding="utf-8", errors="surrogateescape"))
    except Exception:
        continue
    if not isinstance(doc, dict):
        continue
    for t in doc.get("tests", []) or []:
        for st in t.get("stages", []) or []:
            inp = (st.get("input") or {})
            uri = str(inp.get("uri", "") or "")
            if "?" in uri:
                add_form(uri.split("?", 1)[1])
            add(urllib.parse.unquote(uri))
            data = inp.get("data")
            if isinstance(data, list):
                data = "\n".join(map(str, data))
            if data:
                add_form(str(data))
            for v in (inp.get("headers") or {}).values():
                add(str(v))

for f in glob.glob(f"{linj}/tests/*.txt"):
    txt = open(f, encoding="latin-1").read()
    m = re.search(r"--INPUT--\n(.*?)\n--EXPECTED--", txt, re.S)
    if m:
        add(m.group(1).encode("latin-1"))
for f in glob.glob(f"{linj}/data/*.txt"):
    for line in open(f, encoding="latin-1"):
        line = line.rstrip("\n")
        if line and not line.startswith("#"):
            add(line.encode("latin-1"))
            add(urllib.parse.unquote_to_bytes(line))

with open("corpus.hex", "w") as fh:
    for b in sorted(out):
        fh.write(b.hex() + "\n")
print(len(out), "inputs")
