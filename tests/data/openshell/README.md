# OpenShell CLI payload fixtures

Expected shapes of the `openshell` CLI's `--output json` listings used by the
provider-attachment pre-check (#357). **Doc-derived** (not live-captured):
they mirror the CLI's `print_paginated_output_collection` contract — a JSON
object per page with the collection key (`sandboxes` / `providers`) and a
`next_page_token` that is empty on the last page. Entries are objects; the
sandbox entries carry at least a `name`, the attached-provider entries at
least `name` and `type`. If a live gateway capture ever diverges, refresh
these fixtures and the parsers in `sandboxctl/openshell.py` together.
