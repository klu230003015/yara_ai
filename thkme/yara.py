from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class YaraInputs:
    rule_name: str
    author: str
    description: str
    tags: list[str]
    strings: list[str]
    match_scope: str  # any|all
    filetype: str  # none|pe|zip|pdf


def _escape_yara_string(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _filetype_condition(filetype: str) -> str | None:
    ft = (filetype or "none").lower()
    if ft == "pe":
        return "uint16(0) == 0x5A4D"
    if ft == "zip":
        return "uint32(0) == 0x04034B50"
    if ft == "pdf":
        return 'uint32(0) == 0x25504446 /* %PDF */'
    return None


def generate_yara_rule(inputs: YaraInputs) -> str:
    if not inputs.rule_name:
        raise ValueError("rule_name is required")
    if inputs.match_scope not in {"any", "all"}:
        raise ValueError("match_scope must be 'any' or 'all'")
    if not inputs.strings:
        raise ValueError("Provide at least 1 string")

    tags = " ".join([t for t in inputs.tags if t])
    tag_suffix = f" : {tags}" if tags else ""

    meta_lines = [
        f'        author = "{_escape_yara_string(inputs.author or "unknown")}"',
        f'        description = "{_escape_yara_string(inputs.description or "")}"',
    ]

    string_lines: list[str] = []
    for i, s in enumerate(inputs.strings, start=1):
        string_lines.append(f'        $s{i} = "{_escape_yara_string(s)}" ascii nocase')

    base_condition = "any of them" if inputs.match_scope == "any" else "all of them"
    ft_cond = _filetype_condition(inputs.filetype)
    if ft_cond:
        condition = f"({ft_cond}) and ({base_condition})"
    else:
        condition = base_condition

    return (
        f"rule {inputs.rule_name}{tag_suffix}\n"
        "{\n"
        "    meta:\n"
        + "\n".join(meta_lines)
        + "\n"
        "    strings:\n"
        + "\n".join(string_lines)
        + "\n"
        "    condition:\n"
        f"        {condition}\n"
        "}\n"
    )
