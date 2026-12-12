from __future__ import annotations

import html
import logging
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlparse

import httpx

from app.database import db
from app.network_policy import OutboundPolicyError, safe_async_request
from app.services.rpm_parser import normalize_product_name

logger = logging.getLogger(__name__)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_VER = r"\d+(?:\.\d+)+(?:[a-zA-Z0-9._+-]*)?"

_KO_INC_EXC_RE = re.compile(rf"(?P<s_inc>{_VER})\s*이상\s*(?:~|-)?\s*(?P<e_exc>{_VER})\s*(?:미만|이전)")
_KO_INC_INC_RE = re.compile(rf"(?P<s_inc>{_VER})\s*(?:이상\s*)?(?:~|-|부터)?\s*(?P<e_inc>{_VER})\s*(?:이하|까지)")
_KO_TILDE_RE = re.compile(rf"(?P<s_inc>{_VER})\s*~\s*(?P<e_inc>{_VER})")
_KO_EXC_ONLY_RE = re.compile(rf"(?P<e_exc>{_VER})\s*(?:미만|이전)")
_KO_INC_ONLY_RE = re.compile(rf"(?P<e_inc>{_VER})\s*이하")
_EXACT_VER_RE = re.compile(rf"^(?:v)?(?P<exact>{_VER})$", re.IGNORECASE)


class RowspanTableParser(HTMLParser):
    """HTML table extractor that faithfully expands rowspan and colspan attributes."""

    def __init__(self) -> None:
        super().__init__()
        self.depth = 0
        self.in_cell = False
        self.tables: list[list[list[str]]] = []
        self._cur_table: list[list[tuple[str, int, int]]] = []
        self._cur_row: list[tuple[str, int, int]] = []
        self._cur_cell_parts: list[str] = []
        self._cur_rowspan = 1
        self._cur_colspan = 1

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = dict(attrs)
        if t == "table":
            self.depth += 1
            if self.depth == 1:
                self._cur_table = []
        elif self.depth == 1 and t == "tr":
            self._cur_row = []
        elif self.depth == 1 and t in ("td", "th"):
            self.in_cell = True
            self._cur_cell_parts = []
            try:
                self._cur_rowspan = max(1, int(attr_map.get("rowspan") or 1))
            except ValueError:
                self._cur_rowspan = 1
            try:
                self._cur_colspan = max(1, int(attr_map.get("colspan") or 1))
            except ValueError:
                self._cur_colspan = 1
        elif self.in_cell and t in ("br", "p", "div", "li"):
            self._cur_cell_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "table":
            if self.depth == 1 and self._cur_table:
                self.tables.append(self._expand_spans(self._cur_table))
            self.depth = max(0, self.depth - 1)
        elif self.depth == 1 and t == "tr":
            if self._cur_row:
                self._cur_table.append(self._cur_row)
        elif self.depth == 1 and t in ("td", "th"):
            self.in_cell = False
            txt = re.sub(r"[ \t]+", " ", "".join(self._cur_cell_parts)).strip()
            txt = re.sub(r"\n+", "\n", txt)
            self._cur_row.append((txt, self._cur_rowspan, self._cur_colspan))

    def handle_data(self, data: str) -> None:
        if self.in_cell:
            self._cur_cell_parts.append(html.unescape(data))

    @staticmethod
    def _expand_spans(raw_rows: list[list[tuple[str, int, int]]]) -> list[list[str]]:
        grid: list[list[str]] = []
        pending: dict[int, tuple[str, int]] = {}
        for raw_row in raw_rows:
            row_out: list[str] = []
            col = 0
            raw_i = 0
            while raw_i < len(raw_row) or col in pending:
                if col in pending:
                    txt, rem = pending[col]
                    row_out.append(txt)
                    if rem > 1:
                        pending[col] = (txt, rem - 1)
                    else:
                        del pending[col]
                    col += 1
                elif raw_i < len(raw_row):
                    txt, rs, cs = raw_row[raw_i]
                    raw_i += 1
                    for _ in range(cs):
                        row_out.append(txt)
                        if rs > 1:
                            pending[col] = (txt, rs - 1)
                        col += 1
            grid.append(row_out)
        return grid


def parse_korean_version_cell(cell_text: str) -> list[dict[str, Any]]:
    """Parse a Korean version-range cell (possibly multi-line) into structured range dicts."""
    results: list[dict[str, Any]] = []
    if not cell_text:
        return results

    chunks = [c.strip() for c in re.split(r"[\n,;]+", cell_text) if c.strip()]
    for chunk in chunks:
        s_inc = e_exc = e_inc = exact = None
        m = _KO_INC_EXC_RE.search(chunk)
        if m:
            s_inc, e_exc = m.group("s_inc"), m.group("e_exc")
        else:
            m = _KO_INC_INC_RE.search(chunk)
            if m:
                s_inc, e_inc = m.group("s_inc"), m.group("e_inc")
            else:
                m = _KO_TILDE_RE.search(chunk)
                if m:
                    s_inc, e_inc = m.group("s_inc"), m.group("e_inc")
                else:
                    m = _KO_EXC_ONLY_RE.search(chunk)
                    if m:
                        e_exc = m.group("e_exc")
                    else:
                        m = _KO_INC_ONLY_RE.search(chunk)
                        if m:
                            e_inc = m.group("e_inc")
                        else:
                            m = _EXACT_VER_RE.match(chunk)
                            if m:
                                exact = m.group("exact")

        if any([s_inc, e_exc, e_inc, exact]):
            parts: list[str] = []
            if s_inc:
                parts.append(f">= {s_inc}")
            if e_exc:
                parts.append(f"< {e_exc}")
            elif e_inc:
                parts.append(f"<= {e_inc}")
            rng_label = " ".join(parts) if parts else f"= {exact}"
            results.append(
                {
                    "version": exact or "*",
                    "versionStartIncluding": s_inc,
                    "versionStartExcluding": None,
                    "versionEndIncluding": e_inc,
                    "versionEndExcluding": e_exc,
                    "range_label": rng_label,
                }
            )
    return results


def parse_boho_affected_table(html_text: str, cve_id: str | None = None) -> list[dict[str, Any]]:
    """Extract structured affected products & fixed versions from a BoHoNaRa advisory HTML page."""
    parser = RowspanTableParser()
    parser.feed(html_text or "")

    target_cve = cve_id.upper().strip() if cve_id else None
    extracted: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    for table in parser.tables:
        if len(table) < 2:
            continue
        header = [c.replace(" ", "").lower() for c in table[0]]
        prod_col = next((i for i, h in enumerate(header) if any(k in h for k in ("제품", "소프트웨어", "패키지", "품명"))), None)
        ver_col = next((i for i, h in enumerate(header) if any(k in h for k in ("영향", "취약버전", "대상버전"))), None)
        if prod_col is None and ver_col is None:
            continue
        cve_col = next((i for i, h in enumerate(header) if any(k in h for k in ("취약점", "cve"))), None)
        fix_col = next((i for i, h in enumerate(header) if any(k in h for k in ("해결", "조치", "패치", "업데이트"))), None)

        for row in table[1:]:
            if prod_col is not None and prod_col >= len(row):
                continue

            # Filter to target CVE if the table has a CVE column and a specific CVE was requested
            if target_cve and cve_col is not None and cve_col < len(row):
                row_cves = [c.upper() for c in _CVE_RE.findall(row[cve_col])]
                if row_cves and target_cve not in row_cves:
                    continue

            raw_product = row[prod_col].strip() if (prod_col is not None and prod_col < len(row)) else ""
            raw_product = raw_product.replace("\n", " ").strip()
            if not raw_product:
                continue

            norm_product = normalize_product_name(raw_product)
            ver_cell = row[ver_col].strip() if (ver_col is not None and ver_col < len(row)) else ""
            fix_cell = row[fix_col].replace("\n", ", ").strip() if (fix_col is not None and fix_col < len(row)) else ""

            ranges = parse_korean_version_cell(ver_cell)
            if not ranges:
                ranges = [
                    {
                        "version": "*",
                        "versionStartIncluding": None,
                        "versionStartExcluding": None,
                        "versionEndIncluding": None,
                        "versionEndExcluding": None,
                        "range_label": ver_cell[:80],
                    }
                ]

            for rng in ranges:
                key = (norm_product, rng["range_label"], fix_cell)
                if key in seen:
                    continue
                seen.add(key)
                extracted.append(
                    {
                        "vendor": "boho.or.kr",
                        "product": norm_product,
                        "product_display": raw_product,
                        "fixed_version": fix_cell,
                        "source": "보호나라 표",
                        **rng,
                    }
                )
    return extracted


ALLOWED_BOHO_HOSTS = frozenset({"boho.or.kr", "www.boho.or.kr"})


def is_allowed_boho_url(url: str) -> bool:
    """Allow only http(s) URLs targeting boho.or.kr or www.boho.or.kr."""
    cleaned = (url or "").strip()
    if not cleaned:
        return False
    try:
        parsed = urlparse(cleaned)
    except Exception:
        return False
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").rstrip(".").lower()
    return scheme in {"http", "https"} and hostname in ALLOWED_BOHO_HOSTS


def _validate_boho_url(url: str) -> str:
    if not is_allowed_boho_url(url):
        raise OutboundPolicyError(f"허용되지 않은 보호나라 도메인 URL입니다: {url}")
    return url.strip()


def _find_boho_urls_for_cve(cve_id: str, related_articles: list[dict[str, Any]]) -> list[str]:
    """Find boho.or.kr advisory URLs directly linked to the CVE or sharing the same advisory title."""
    urls: list[str] = []
    titles: list[str] = []
    for art in related_articles:
        link = (art.get("link") or "").strip()
        if is_allowed_boho_url(link) and link not in urls:
            urls.append(link)
        title = (art.get("title") or "").strip()
        if title and title not in titles:
            titles.append(title)

    # If only KNVD article matched the CVE in RSS summary, look for the matching BoHoNaRa advisory by title
    if not urls and titles:
        with db.connection() as conn:
            for t in titles[:3]:
                rows = conn.execute(
                    "SELECT link FROM articles WHERE link LIKE '%boho.or.kr%' AND title = ? ORDER BY published_at DESC LIMIT 2",
                    (t,),
                ).fetchall()
                for r in rows:
                    row_link = (r["link"] or "").strip()
                    if is_allowed_boho_url(row_link) and row_link not in urls:
                        urls.append(row_link)
    return urls[:2]


async def fetch_boho_affected_products(
    cve_id: str,
    related_articles: list[dict[str, Any]],
    *,
    client: httpx.AsyncClient | None = None,
) -> list[dict[str, Any]]:
    """Fetch and parse the '영향을 받는 제품 및 해결 방안' HTML table from matching BoHoNaRa advisories."""
    urls = _find_boho_urls_for_cve(cve_id, related_articles)
    if not urls:
        return []

    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; VulnWatchBot/1.0)",
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
    }
    collected: list[dict[str, Any]] = []

    async def _fetch_all(active_client: httpx.AsyncClient, req_headers: dict[str, str] | None) -> None:
        for url in urls:
            try:
                resp = await safe_async_request(
                    "GET",
                    url,
                    client=active_client,
                    timeout=12.0,
                    headers=req_headers,
                    max_redirects=5,
                    max_bytes=5 * 1024 * 1024,
                    url_validator=_validate_boho_url,
                )
                if resp.status_code != 200:
                    continue
                rows = parse_boho_affected_table(resp.text, cve_id=cve_id)
                collected.extend(rows)
            except Exception as exc:
                logger.warning("BoHoNaRa table fetch failed (%s): %s", url, exc)

    if client is not None:
        await _fetch_all(client, headers)
    else:
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=False, headers=headers) as owned_client:
            await _fetch_all(owned_client, None)
    return collected
