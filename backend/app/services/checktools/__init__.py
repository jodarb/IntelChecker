"""The security tools of the Check tab: one module per kind of tool, each with
TYPE, LABEL, SUPPORTS (artifact types), FIELDS (what an admin fills in; "secret" ones are
never sent back), `check(cfg, indicator, type)` and `test(cfg)`. See common.py for the
shape of a result."""
from app.services.checktools import akamai, crowdstrike, defender, imperva

TOOLS = {m.TYPE: m for m in (crowdstrike, defender, akamai, imperva)}

# What can be checked, for now.
ARTIFACT_TYPES = ("ip", "domain", "url", "hash")


def types() -> list[dict]:
    """The kinds of tool, for the settings form."""
    return [{"type": m.TYPE, "label": m.LABEL, "supports": list(m.SUPPORTS),
             "fields": [{k: v for k, v in f.items() if k != "pattern"} for f in m.FIELDS]}
            for m in TOOLS.values()]
