#!/usr/bin/env python3
"""Make tests/data/ml-dsa/rfc9964.json from the text of RFC 9964.

Usage: python3 tools/rfc9964-examples.py rfc9964.txt > tests/data/ml-dsa/rfc9964.json

The text is https://www.rfc-editor.org/rfc/rfc9964.txt. Appendix A has six examples, a JOSE one
and a COSE one for each parameter set (figures 3 to 8). From each: the bytes signed, the
signature and the public key, and from the COSE ones the key as the RFC encodes it (a private
key). The values are the RFC's, with its line breaks removed.
"""

import json
import re
import sys

FIELDS = ("key", "raw_to_be_signed", "raw_signature", "raw_public_key")


def main(path):
    text = open(path, encoding="utf-8-sig").read()
    # Page breaks never fall inside a figure of the text form; a value is hexadecimal broken
    # over lines.
    examples = []
    figures = list(re.finditer(r"^\s+Figure (\d): (ML_DSA_\d\d)", text, re.MULTILINE))
    start = text.index("Appendix A.  Examples\n\n")
    for figure in figures:
        number = int(figure.group(1))
        if number < 3:
            continue
        body = text[start:figure.start()]
        start = figure.end()
        example = {"figure": number, "name": figure.group(2).replace("_", "-", 1).replace("_", "-"),
                   "kind": "JOSE" if number < 6 else "COSE"}
        for field in FIELDS:
            found = re.search(r'"%s": "([0-9a-f\s]+)"' % field, body)
            if found:
                example[field] = re.sub(r"\s", "", found.group(1))
        examples.append(example)
    json.dump({"examples": examples}, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(sys.argv[1])
