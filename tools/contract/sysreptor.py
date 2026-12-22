# Runs inside the SysReptor image: imports the archive with SysReptor's own importer.
from sysreptor.pentests.import_export import import_templates
from sysreptor.pentests.models import FindingTemplate

expected = EXPECTED  # noqa: F821 - set by run.sh
for run in (1, 2):
    with open("/in/vulnatrix-sysreptor.tar.gz", "rb") as f:
        templates = import_templates(f)
    assert len(templates) == expected, len(templates)
    print(f"import {run}: {len(templates)} templates, {FindingTemplate.objects.count()} in the library")
for t in templates:
    m = t.main_translation
    assert m.data["title"] and m.data["recommendation"] and m.data["references"]
    assert not m.data.get("cvss"), "a CVSS vector was exported"
    print(" ", m.title, "|", m.language, m.status, "| risk", m.risk_level, m.risk_score, "|", t.tags)

# With --include-typical-cvss: the vector is read, and SysReptor rates it.
with open("/in/sysreptor-cvss.tar.gz", "rb") as f:
    templates = import_templates(f)
rated = [t.main_translation for t in templates if t.main_translation.data.get("cvss")]
assert rated and len(rated) < len(templates), "the sample needs findings with and without a vector"
for m in rated:
    m.update_risk_score()
    print("  with vector:", m.title, "|", m.data["cvss"], "| risk", m.risk_level, m.risk_score)
