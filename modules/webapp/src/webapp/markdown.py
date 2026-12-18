"""A small Markdown-to-HTML renderer. Escape first; it never passes raw HTML through.

Supported: ATX headings (# to ######), paragraphs, bullet lists, numbered
lists (with their start number), fenced code blocks (``` or ~~~, with an
optional language tag), block quotes, pipe tables (with or without outer
pipes, alignment row, escaped \\| in cells), bold, italic, inline code, and
links to http(s), #anchors, or plain relative paths.
"""

from __future__ import annotations

import html
import re

_LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_CODE = re.compile(r"`([^`]+)`")
_BOLD = re.compile(r"\*\*([^*]+)\*\*")
_ITAL = re.compile(r"(?<![\w*])\*([^*\s][^*]*)\*(?!\w)")
_HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_FENCE = re.compile(r"^(```+|~~~+)\s*([\w+-]*)\s*$")
_BULLET = re.compile(r"^[-*+]\s+")
_NUMBER = re.compile(r"^(\d{1,9})[.)]\s+")
_TABLE_SEP = re.compile(r"^\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?$")
_SAFE_HREF = re.compile(r"^(https?://[^\s\"'<>]+|#[\w-]*|[\w][\w./-]*)$")


def _inline(text: str) -> str:
    parts = _CODE.split(text)
    out = []
    for i, part in enumerate(parts):
        if i % 2:
            out.append(f"<code>{html.escape(part)}</code>")
            continue
        s = html.escape(part)
        s = _BOLD.sub(r"<strong>\1</strong>", s)
        s = _ITAL.sub(r"<em>\1</em>", s)

        def link(m: re.Match[str]) -> str:
            href = html.unescape(m.group(2))
            if _SAFE_HREF.match(href):
                return f'<a href="{html.escape(href)}" rel="noopener noreferrer">{m.group(1)}</a>'
            return m.group(1)

        out.append(_LINK.sub(link, s))
    return "".join(out)


def _split_row(row: str) -> list[str]:
    row = row.strip()
    if row.startswith("|"):
        row = row[1:]
    if row.endswith("|") and not row.endswith("\\|"):
        row = row[:-1]
    cells = re.split(r"(?<!\\)\|", row)
    return [c.strip().replace("\\|", "|") for c in cells]


def _is_table_start(lines: list[str], i: int) -> bool:
    if i + 1 >= len(lines):
        return False
    head, sep = lines[i].strip(), lines[i + 1].strip()
    return "|" in head and ("|" in sep or head.startswith("|")) and _TABLE_SEP.match(sep) is not None


def _table(head: str, sep: str, rows: list[str]) -> str:
    header = _split_row(head)
    aligns = []
    for c in _split_row(sep):
        left, right = c.startswith(":"), c.endswith(":")
        aligns.append("center" if left and right else "right" if right else "left" if left else None)
    n = len(header)

    def cell(tag: str, text: str, idx: int) -> str:
        a = aligns[idx] if idx < len(aligns) else None
        attr = f' class="al-{a}"' if a else ""
        return f"<{tag}{attr}>{_inline(text)}</{tag}>"

    h = "".join(cell("th", c, k) for k, c in enumerate(header))
    body = []
    for r in rows:
        cells = (_split_row(r) + [""] * n)[:n]
        body.append("<tr>" + "".join(cell("td", c, k) for k, c in enumerate(cells)) + "</tr>")
    return f"<table><thead><tr>{h}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def render(md: str) -> str:
    lines = md.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    para: list[str] = []
    i = 0

    def flush() -> None:
        if para:
            out.append("<p>" + _inline(" ".join(para)) + "</p>")
            para.clear()

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        fence = _FENCE.match(stripped)
        if fence:
            flush()
            marker = fence.group(1)
            lang = fence.group(2)
            i += 1
            code = []
            close = re.compile(r"^" + re.escape(marker[0]) + "{" + str(len(marker)) + r",}\s*$")
            while i < len(lines) and not close.match(lines[i].strip()):
                code.append(lines[i])
                i += 1
            cls = f' class="lang-{html.escape(lang)}"' if lang else ""
            out.append(f"<pre><code{cls}>" + html.escape("\n".join(code)) + "</code></pre>")
            i += 1  # closing fence (or end of input)
            continue

        if not stripped:
            flush()
            i += 1
            continue

        m = _HEADING.match(stripped)
        if m:
            flush()
            n = len(m.group(1))
            out.append(f"<h{n}>{_inline(m.group(2))}</h{n}>")
            i += 1
            continue

        if _is_table_start(lines, i):
            flush()
            head, sep = lines[i], lines[i + 1]
            i += 2
            rows = []
            while i < len(lines) and lines[i].strip() and "|" in lines[i]:
                rows.append(lines[i])
                i += 1
            out.append(_table(head, sep, rows))
            continue

        if stripped.startswith(">"):
            flush()
            quote = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip()[1:].strip())
                i += 1
            out.append("<blockquote>" + render("\n".join(quote)) + "</blockquote>")
            continue

        num = _NUMBER.match(stripped)
        if _BULLET.match(stripped) or num:
            flush()
            pat = _NUMBER if num else _BULLET
            items: list[str] = []
            while i < len(lines):
                s = lines[i].strip()
                if pat.match(s):
                    items.append(pat.sub("", s, count=1))
                elif s and items and lines[i].startswith((" ", "\t")):
                    # Indented continuation, including indented sub-items, joins the item.
                    items[-1] += " " + s
                else:
                    break
                i += 1
            lis = "".join(f"<li>{_inline(t)}</li>" for t in items)
            if num:
                start = int(num.group(1))
                attr = f' start="{start}"' if start != 1 else ""
                out.append(f"<ol{attr}>{lis}</ol>")
            else:
                out.append(f"<ul>{lis}</ul>")
            continue

        para.append(stripped)
        i += 1
    flush()
    return "\n".join(out)
