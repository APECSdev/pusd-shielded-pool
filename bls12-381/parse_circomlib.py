#!/usr/bin/env python3
# parse_circomlib.py — parse circomlib's poseidon_constants.circom into JSON.
# Source: /root/bls-test/node_modules/circomlib/circuits/poseidon_constants.circom
# Emits circomlib_constants.json: {"C": {t: [...]}, "M": {t: [[...]]},
#                                  "P": {t: [[...]]}, "S": {t: [...]}}

import json
import re
import sys

SRC = "../node_modules/circomlib/circuits/poseidon_constants.circom"


def parse():
    with open(SRC) as f:
        text = f.read()

    out = {"C": {}, "M": {}, "P": {}, "S": {}}
    for fn in ("C", "M", "P", "S"):
        m = re.search(r"function POSEIDON_%s\(t\) \{(.*?)\n\}" % fn, text, re.S)
        if not m:
            sys.exit("function POSEIDON_%s not found" % fn)
        body = m.group(1)
        # blocks: if (t==N) { return [ ... ]; }
        for bm in re.finditer(r"if \(t==(\d+)\) \{\s*return\s*(\[.*?\]);\s*\}", body, re.S):
            t = int(bm.group(1))
            raw = bm.group(2)
            # count nesting depth: M/P are [[..],[..]] (2D), C/S are flat [..]
            if fn in ("M", "P"):
                rows = re.findall(r"\[(.*?)\]", raw[1:-1], re.S)
                mat = []
                for r in rows:
                    mat.append([int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", r)])
                out[fn][t] = mat
            else:
                out[fn][t] = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", raw)]
    return out


def main():
    data = parse()
    with open("circomlib_constants.json", "w") as f:
        json.dump(data, f, indent=1)
    for fn in ("C", "S"):
        for t in sorted(data[fn]):
            print("POSEIDON_%s(%d): %d entries" % (fn, t, len(data[fn][t])))
    for fn in ("M", "P"):
        for t in sorted(data[fn]):
            print("POSEIDON_%s(%d): %dx%d" % (fn, t, len(data[fn][t]), len(data[fn][t][0])))


if __name__ == "__main__":
    main()
