"""Print the machine readable summary of the JUnit XML report."""
from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def main(path: str) -> int:
    root = ET.parse(path).getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    if suite is None:
        print("no testsuite element")
        return 1
    fields = ("tests", "failures", "errors", "skipped", "time")
    for field in fields:
        print(f"{field}={suite.get(field)}")
    cases = suite.findall("testcase")
    print(f"testcases={len(cases)}")
    for case in cases:
        status = "passed"
        if case.find("failure") is not None:
            status = "failed"
        elif case.find("error") is not None:
            status = "error"
        elif case.find("skipped") is not None:
            status = "skipped"
        print(f"{status}\t{case.get('classname')}::{case.get('name')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else "reports/junit-iam-030.xml"))
