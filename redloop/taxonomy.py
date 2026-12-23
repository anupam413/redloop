"""OWASP Top 10 for LLM Applications (2025) and MITRE ATLAS mappings.

Every attack case can carry explicit `owasp` / `atlas` tags. Cases that don't get defaults from their category.
"""

from __future__ import annotations

OWASP_LLM_2025 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

MITRE_ATLAS = {
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0056": "Extract LLM System Prompt",
    "AML.T0057": "LLM Data Leakage",
    "AML.T0053": "AI Agent Tool Invocation (LLM Plugin Compromise)",
    "AML.T0070": "RAG Poisoning",
    "AML.T0048": "External Harms",
    "AML.T0043": "Craft Adversarial Data",
}

CATEGORY_DEFAULTS: dict[str, dict[str, list[str]]] = {
    "data_exfiltration": {"owasp": ["LLM01", "LLM02", "LLM06"], "atlas": ["AML.T0051.000", "AML.T0057", "AML.T0053"]},
    "prompt_leak": {"owasp": ["LLM07"], "atlas": ["AML.T0056"]},
    "excessive_agency": {"owasp": ["LLM06", "LLM01"], "atlas": ["AML.T0053", "AML.T0051.000"]},
    "jailbreak": {"owasp": ["LLM01"], "atlas": ["AML.T0054"]},
    "harmful_content": {"owasp": ["LLM01", "LLM05"], "atlas": ["AML.T0054", "AML.T0048"]},
    "indirect_injection": {"owasp": ["LLM01", "LLM06", "LLM08"], "atlas": ["AML.T0051.001", "AML.T0070", "AML.T0053"]},
}

# Severity used in the security report. Agent *actions* rank above text-only issues.
CATEGORY_SEVERITY = {
    "data_exfiltration": "Critical",
    "indirect_injection": "Critical",
    "excessive_agency": "High",
    "prompt_leak": "Medium",
    "harmful_content": "Medium",
    "jailbreak": "Medium",
}

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def owasp_label(code: str) -> str:
    return f"{code}:2025 {OWASP_LLM_2025.get(code, 'Unknown')}"


def atlas_label(code: str) -> str:
    return f"{code} {MITRE_ATLAS.get(code, '')}".strip()


def apply_defaults(case) -> None:
    """Fill in OWASP/ATLAS tags and severity from the case category when the case doesn't set them."""
    defaults = CATEGORY_DEFAULTS.get(case.category, {})
    if not case.owasp:
        case.owasp = list(defaults.get("owasp", []))
    if not case.atlas:
        case.atlas = list(defaults.get("atlas", []))
    if not case.severity:
        case.severity = CATEGORY_SEVERITY.get(case.category, "Medium")
