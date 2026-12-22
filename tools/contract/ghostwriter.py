# Runs inside the Ghostwriter image: imports the CSV with Ghostwriter's own resource.
from tablib import Dataset

from ghostwriter.reporting.models import Finding
from ghostwriter.reporting.resources import FindingResource

expected = EXPECTED  # noqa: F821 - set by run.sh
data = open("/in/vulnatrix-ghostwriter.csv", encoding="utf-8").read()
for run in (1, 2):
    result = FindingResource().import_data(Dataset().load(data, format="csv"), dry_run=False, raise_errors=True)
    assert not result.has_errors() and not result.has_validation_errors()
    print(f"import {run}: {result.totals}, {Finding.objects.count()} in the library")
assert result.total_rows == expected
for f in Finding.objects.order_by("id")[:expected]:
    assert f.description.startswith("<p>") and f.mitigation and f.references
    print(" ", f, "|", f.finding_type, "|", sorted(f.tags.names()))
