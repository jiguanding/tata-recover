#!/usr/bin/env python3
"""Runs tata-recover and the independent implementation on every case of the vector file and compares, byte for byte,
their stdout and exit codes with each other and with the expected values in the vector (ci/INDEPENDENT.md)."""
import json
import os
import subprocess
import sys
import tempfile


def run(cmd, env):
    r = subprocess.run(cmd, capture_output=True, env=env, timeout=120)
    return r.stdout, r.returncode


def main():
    tool, impl, vecs = sys.argv[1], sys.argv[2], sys.argv[3:]
    cases = [c for v in vecs for c in json.load(open(v, encoding="utf-8"))["cases"]]
    if not cases:
        # An empty or missing vector set compares nothing: never report that as agreement.
        print("no vector cases to compare")
        return 1
    env = {"PATH": os.environ.get("PATH", "")}
    bad = []
    with tempfile.TemporaryDirectory() as d:
        f, c = os.path.join(d, "backup.json"), os.path.join(d, "code.txt")
        for case in cases:
            with open(f, "wb") as h:
                h.write(case["file"].encode("utf-8"))
            with open(c, "wb") as h:
                # codeHex: a code file whose bytes are not UTF-8 (raw bytes in hex).
                h.write(bytes.fromhex(case["codeHex"]) if "codeHex" in case else case["code"].encode("utf-8"))
            os.chmod(c, 0o600)
            want = (case["stdout"].encode("utf-8"), case["exit"])
            got_tool = run([tool, "--json", "--rc-file", c, f], env)
            got_impl = run([impl, f, c], env)
            if got_tool != want:
                bad.append(f"{case['id']}: tool differs from the vector")
            if got_impl != want:
                bad.append(f"{case['id']}: independent implementation differs: {got_impl[0][:200]!r} exit {got_impl[1]}")
    for b in bad:
        print(b)
    print(f"{len(cases) - len(bad)}/{len(cases)} cases agree" if not bad else f"{len(bad)} differences")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
