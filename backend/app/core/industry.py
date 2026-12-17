"""Official activity codes → the landscape's sectors (core/sectors.py).

  NACE Rev. 2   EU classification. France's NAF ("30.30Z") and the UK's SIC 2007
                ("30300") share its two-digit divisions, which is all the sector needs.
  US SIC        the 4-digit Standard Industrial Classification SEC EDGAR files each
                registrant under ("3571 Electronic Computers").

Holding and head-office codes (NACE 64.20 / 70.10, US SIC 6719 / 6770) say nothing
about what the group does, so they map to no sector and the next source decides.
The mapping follows how ransomware.live files its victims: construction under
Manufacturing, real estate and business services under Professional Services,
telecoms and media under Technology.
"""
import re

# NACE Rev. 2 division → (English label, sector or None)
_NACE: dict[int, tuple[str, str | None]] = {
    1: ("Crop and animal production", "Agriculture and Food Production"),
    2: ("Forestry and logging", "Agriculture and Food Production"),
    3: ("Fishing and aquaculture", "Agriculture and Food Production"),
    5: ("Mining of coal and lignite", "Energy & Utilities"),
    6: ("Extraction of crude petroleum and natural gas", "Energy & Utilities"),
    7: ("Mining of metal ores", "Energy & Utilities"),
    8: ("Other mining and quarrying", "Energy & Utilities"),
    9: ("Mining support service activities", "Energy & Utilities"),
    10: ("Manufacture of food products", "Agriculture and Food Production"),
    11: ("Manufacture of beverages", "Agriculture and Food Production"),
    12: ("Manufacture of tobacco products", "Agriculture and Food Production"),
    13: ("Manufacture of textiles", "Manufacturing"),
    14: ("Manufacture of wearing apparel", "Manufacturing"),
    15: ("Manufacture of leather products", "Manufacturing"),
    16: ("Manufacture of wood products", "Manufacturing"),
    17: ("Manufacture of paper products", "Manufacturing"),
    18: ("Printing and reproduction of recorded media", "Manufacturing"),
    19: ("Manufacture of coke and refined petroleum products", "Energy & Utilities"),
    20: ("Manufacture of chemicals", "Manufacturing"),
    21: ("Manufacture of pharmaceutical products", "Healthcare"),
    22: ("Manufacture of rubber and plastic products", "Manufacturing"),
    23: ("Manufacture of other non-metallic mineral products", "Manufacturing"),
    24: ("Manufacture of basic metals", "Manufacturing"),
    25: ("Manufacture of fabricated metal products", "Manufacturing"),
    26: ("Manufacture of computer, electronic and optical products", "Technology"),
    27: ("Manufacture of electrical equipment", "Manufacturing"),
    28: ("Manufacture of machinery and equipment", "Manufacturing"),
    29: ("Manufacture of motor vehicles", "Manufacturing"),
    30: ("Manufacture of other transport equipment", "Manufacturing"),
    31: ("Manufacture of furniture", "Manufacturing"),
    32: ("Other manufacturing", "Manufacturing"),
    33: ("Repair and installation of machinery and equipment", "Manufacturing"),
    35: ("Electricity, gas, steam and air conditioning supply", "Energy & Utilities"),
    36: ("Water collection, treatment and supply", "Energy & Utilities"),
    37: ("Sewerage", "Energy & Utilities"),
    38: ("Waste collection, treatment and disposal", "Energy & Utilities"),
    39: ("Remediation and other waste management", "Energy & Utilities"),
    41: ("Construction of buildings", "Manufacturing"),
    42: ("Civil engineering", "Manufacturing"),
    43: ("Specialised construction activities", "Manufacturing"),
    45: ("Wholesale and retail trade of motor vehicles", "Retail & E-Commerce"),
    46: ("Wholesale trade", "Retail & E-Commerce"),
    47: ("Retail trade", "Retail & E-Commerce"),
    49: ("Land transport and transport via pipelines", "Transportation"),
    50: ("Water transport", "Transportation"),
    51: ("Air transport", "Transportation"),
    52: ("Warehousing and support activities for transportation", "Transportation"),
    53: ("Postal and courier activities", "Transportation"),
    55: ("Accommodation", "Hospitality"),
    56: ("Food and beverage service activities", "Hospitality"),
    58: ("Publishing activities", "Technology"),
    59: ("Motion picture, video and television production", "Technology"),
    60: ("Programming and broadcasting activities", "Technology"),
    61: ("Telecommunications", "Technology"),
    62: ("Computer programming and consultancy", "Technology"),
    63: ("Information service activities", "Technology"),
    64: ("Financial service activities", "Financial Services"),
    65: ("Insurance and pension funding", "Financial Services"),
    66: ("Activities auxiliary to financial services", "Financial Services"),
    68: ("Real estate activities", "Professional Services"),
    69: ("Legal and accounting activities", "Professional Services"),
    70: ("Activities of head offices; management consultancy", "Professional Services"),
    71: ("Architectural and engineering activities", "Professional Services"),
    72: ("Scientific research and development", "Professional Services"),
    73: ("Advertising and market research", "Professional Services"),
    74: ("Other professional, scientific and technical activities", "Professional Services"),
    75: ("Veterinary activities", "Healthcare"),
    77: ("Rental and leasing activities", "Professional Services"),
    78: ("Employment activities", "Professional Services"),
    79: ("Travel agency and tour operator activities", "Hospitality"),
    80: ("Security and investigation activities", "Professional Services"),
    81: ("Services to buildings and landscape activities", "Professional Services"),
    82: ("Office administrative and business support activities", "Professional Services"),
    84: ("Public administration and defence", "Government & Defense"),
    85: ("Education", "Education"),
    86: ("Human health activities", "Healthcare"),
    87: ("Residential care activities", "Healthcare"),
    88: ("Social work activities without accommodation", "Healthcare"),
    90: ("Creative, arts and entertainment activities", "Hospitality"),
    91: ("Libraries, archives, museums and other cultural activities", "Education"),
    92: ("Gambling and betting activities", "Hospitality"),
    93: ("Sports activities and amusement and recreation activities", "Hospitality"),
    94: ("Activities of membership organisations", None),
    95: ("Repair of computers and personal and household goods", "Professional Services"),
    96: ("Other personal service activities", None),
    97: ("Activities of households as employers", None),
    98: ("Undifferentiated activities of private households", None),
    99: ("Activities of extraterritorial organisations", "Government & Defense"),
}

# Codes that describe the legal structure, not the business.
_NACE_HOLDING = {"6420", "6421", "7010"}   # 6421: NACE Rev. 2.1 (CNAE 2025)
_SIC_HOLDING = {"6719", "6770", "6792", "6794", "6795", "6798", "6799"}


def _digits(code: str | None) -> str:
    return re.sub(r"\D", "", code or "")


def nace(code: str | None) -> dict | None:
    """{"code", "division", "label", "sector"} for a NACE / NAF / UK SIC 2007 code
    ("30.30Z", "62020", "70.10Z"); None when it is not one. `sector` is None for
    holding / head-office codes."""
    d = _digits(code)
    if len(d) < 2 or int(d[:2]) not in _NACE:
        return None
    label, sector = _NACE[int(d[:2])]
    if d[:4] in _NACE_HOLDING:
        label, sector = ("Holding companies" if d[:3] == "642" else "Activities of head offices"), None
    return {"code": (code or "").strip(), "division": d[:2], "label": label, "sector": sector}


def us_sic(code: str | None) -> str | None:
    """Sector of a 4-digit US SIC code (SEC EDGAR), None if it says nothing useful."""
    d = _digits(code)
    if len(d) < 2:
        return None
    d4, g = d[:4].ljust(4, "0"), int(d[:2])
    if d4 in _SIC_HOLDING:
        return None
    if d4[:3] == "283" or d4[:3] == "384" or d4[:3] == "385":    # drugs, medical instruments, ophthalmic
        return "Healthcare"
    if d4[:3] in ("357", "367") or d4[:3] == "737":                # computers, semiconductors, software
        return "Technology"
    if d4 == "4581" or 40 <= g <= 47:                             # transport (4581: airports)
        return "Transportation"
    if g <= 9:
        return "Agriculture and Food Production"
    if g <= 14:
        return "Energy & Utilities"
    if g <= 17:
        return "Manufacturing"                                    # construction
    if g in (20, 21):
        return "Agriculture and Food Production"
    if g == 29:
        return "Energy & Utilities"                               # petroleum refining
    if g <= 39:
        return "Manufacturing"
    if g == 48:
        return "Technology"                                       # communications
    if g == 49:
        return "Energy & Utilities"
    if g == 58:
        return "Hospitality"                                      # eating and drinking places
    if 50 <= g <= 59:
        return "Retail & E-Commerce"
    if g == 65:
        return "Professional Services"                            # real estate
    if 60 <= g <= 67:
        return "Financial Services"
    if g in (70, 79):
        return "Hospitality"
    if g in (80, 83):
        return "Healthcare"
    if g == 82:
        return "Education"
    if g in (78,):
        return "Technology"                                       # motion pictures
    if g in (72, 73, 75, 76, 81, 87, 89):
        return "Professional Services"
    if 91 <= g <= 97:
        return "Government & Defense"
    return None
