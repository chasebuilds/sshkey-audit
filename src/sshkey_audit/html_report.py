"""Render the audit as one self-contained HTML file."""

from __future__ import annotations

import json

from .audit import AuditResult
from .html_template import TEMPLATE


def to_html(res: AuditResult) -> str:
    data = json.dumps(res.to_dict(), ensure_ascii=False, separators=(",", ":"))
    data = data.replace("</", "<\\/").replace("<!--", "<\\u0021--")
    return TEMPLATE.replace("__DATA__", data)
