# Runs inside the DefectDojo image: reads both files with DefectDojo's own parsers.
import io
import json

from dojo.models import Test
from dojo.tools.generic.parser import GenericParser
from dojo.tools.sarif.parser import SarifParser

expected = EXPECTED  # noqa: F821 - set by run.sh
raw = open("/in/vulnatrix-defectdojo.json", encoding="utf-8").read()


KEYS = json.loads(raw)["findings"][0].keys()


class File(io.StringIO):
    name = "report.json"


tests = GenericParser().get_tests("Generic Findings Import", File(raw))
assert len(tests) == 1 and len(tests[0].findings) == expected
for f in tests[0].findings:
    f.clean_fields(exclude=[x.name for x in f._meta.fields if x.name not in KEYS])
    assert not f.active and not f.verified
    print(" ", f.severity, "|", f.title, "| CWE", f.cwe, f.unsaved_cwes, "|", f.unsaved_tags)

broken = json.loads(raw)
del broken["findings"][0]["severity"]
try:
    GenericParser().get_tests("Generic Findings Import", File(json.dumps(broken)))
    raise SystemExit("DefectDojo accepted a finding without severity")
except ValueError as e:
    print("  without severity:", e)

with open("/in/vulnatrix.sarif", encoding="utf-8") as f:
    print("  SARIF catalog: findings imported:", len(SarifParser().get_findings(f, Test())))
