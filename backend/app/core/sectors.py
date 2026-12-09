"""Industry sectors for the company threat landscape (services/landscape.py).

The canonical list is ransomware.live's victim categories (every victim in its dump
carries one), so the ransomware counts need no translation. Everything else is
mapped onto them with one English regex per sector: a company's Wikidata industry
("health care", "public transport"), the sectors a threat actor catalogue says an
actor targets (MISP galaxy "targeted-sector", CFR target categories) and MITRE
ATT&CK group descriptions ("…has targeted healthcare and energy organisations").
"""
import re

# ransomware.live category → (pattern over free English text, OpenCTI sector search term)
_SECTORS: dict[str, tuple[str, str]] = {
    "Healthcare": (r"health|hospital|medic|pharma|clinic|biotech", "Health"),
    "Financial Services": (r"financ|\bbank|insurance|investment|fintech|cryptocurrenc|payment", "Finance"),
    "Technology": (r"technolog|software|telecom|internet|semiconductor|high[\s-]?tech|electronics|\bcloud\b|data cent", "Technologies"),
    "Transportation": (r"transport|airline|aviation|railway|logistic|shipping|maritime|airport|freight", "Transportation"),
    "Energy & Utilities": (r"energy|electric|\boil\b|\bgas\b|utilit|\bpower (?:grid|plant|sector|generation)|nuclear|mining", "Energy"),
    "Government & Defense": (r"government|administration|defen[cs]e|military|public sector|diplomat|ministr|intelligence|security service|justice", "Government"),
    "Education": (r"educat|universit|school|academ|think tank|research (?:institut|cent|organi)", "Education"),
    "Retail & E-Commerce": (r"retail|e-?commerce|supermarket|\bshops?\b|consumer goods", "Retail"),
    "Hospitality": (r"hospitality|hotel|touris|travel|restaurant|leisure|casino", "Hospitality"),
    "Agriculture and Food Production": (r"agricultur|\bfood|beverage|farming", "Agriculture"),
    "Manufacturing": (r"manufactur|industr|automotive|chemical|steel|engineering|aerospace|aircraft|shipbuild|machinery|construction", "Manufacturing"),
    "Professional Services": (r"consult|legal|law firm|accounting|professional service|real estate|architect|business service", "Legal"),
}
_RE = {name: re.compile(pattern, re.I) for name, (pattern, _) in _SECTORS.items()}

SECTORS: list[str] = list(_SECTORS)


def opencti_term(sector: str) -> str | None:
    """The word to search OpenCTI's sector entities by."""
    return _SECTORS[sector][1] if sector in _SECTORS else None


def matches(sector: str, text: str | None) -> bool:
    """Whether free text names the sector."""
    return bool(text) and sector in _RE and bool(_RE[sector].search(text))


def classify(texts: list[str]) -> tuple[str | None, str | None]:
    """(sector, the text it came from) for a company's industries: the first one that
    maps, in the given order (Wikidata lists the main industry first)."""
    for text in texts:
        for name, rx in _RE.items():
            if isinstance(text, str) and rx.search(text):
                return name, text
    return None, None
