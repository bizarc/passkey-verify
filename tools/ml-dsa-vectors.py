#!/usr/bin/env python3
"""Make tests/data/ml-dsa/nist.json from NIST's ACVP files for ML-DSA.

Usage: python3 tools/ml-dsa-vectors.py SIGGEN SIGVER > tests/data/ml-dsa/nist.json

SIGGEN and SIGVER are `internalProjection.json` of `gen-val/json-files/ML-DSA-sigGen-FIPS204`
and `ML-DSA-sigVer-FIPS204` in https://github.com/usnistgov/ACVP-Server. Which cases are taken,
and why, is in tests/data/ml-dsa/README.md. Field names are NIST's; the private keys are left out.
"""

import json
import sys


def external(path):
    for group in json.load(open(path))["testGroups"]:
        if group["signatureInterface"] == "external":
            yield group


def case(group, test, source):
    out = {
        "source": source,
        "tgId": group["tgId"],
        "tcId": test["tcId"],
        "parameterSet": group["parameterSet"],
        "preHash": group["preHash"],
        "hashAlg": test["hashAlg"],
        "pk": test["pk"],
        "message": test["message"],
        "context": test["context"],
        "signature": test["signature"],
    }
    if source == "sigGen":
        # What NIST's generator signed is a valid signature under its own interface.
        out["deterministic"] = group["deterministic"]
        out["testPassed"] = True
    else:
        out["testPassed"] = test["testPassed"]
        out["reason"] = test["reason"]
    return out


def main(siggen, sigver):
    cases = []
    for group in external(siggen):
        for test in group["tests"]:
            # Pure ML-DSA with an empty context: the only signatures of this file that
            # an AKP key of RFC 9964 verifies.
            if group["preHash"] == "pure" and test["context"] == "":
                cases.append(case(group, test, "sigGen"))
    for group in external(sigver):
        for test in group["tests"]:
            cases.append(case(group, test, "sigVer"))
    json.dump({"cases": cases}, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
