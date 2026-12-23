"""Paging text for generated DNSFilter list tools: how to fetch the next page, and what to do when a page is cut."""
import json
from typing import Any

from . import generated as G


def shape(op: dict, kw: dict, data: Any) -> str | None:
    if op["method"] != "GET" or not isinstance(data, dict) or not any(p["py"] == "page" for p in op["params"]):
        return None
    rows = data.get("data")
    out = json.loads(G.render(data, op["cls"] != "read"))
    page = kw.get("page") if isinstance(kw.get("page"), dict) else {}
    number = page.get("number") if isinstance(page.get("number"), int) else 1
    size = page.get("size") if isinstance(page.get("size"), int) else None
    cut = (out.get("truncated") is True and "partial" in out) or (isinstance(rows, list) and len(rows) > G.MAX_ITEMS)
    notes = []
    if cut:
        notes.append(f"This page was cut to fit (at most {G.MAX_ITEMS} rows are shown). Repeat the same call with page={{\"number\": {number}, \"size\": 25}} "
                     "(a smaller size) to see every row, then continue with the next number.")
    if isinstance(rows, list) and rows and (size is None or len(rows) >= size):
        step = f" with the same size, page={{\"number\": {number + 1}, \"size\": {size or len(rows)}}}"
        notes.append("DNSFilter does not say how many pages exist; this page was full, so more rows may exist. "
                     f"For the next page repeat the same call{step}. An empty page means the end.")
    if notes:
        out["paging"] = " ".join(notes)
    return json.dumps(out, ensure_ascii=False, separators=(",", ":"))
