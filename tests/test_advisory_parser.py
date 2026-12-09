from __future__ import annotations

from app.services.advisory_parser import parse_boho_affected_table, parse_korean_version_cell
from app.services.asset_matcher import format_asset_impact_report, match_cve_against_assets
from app.services.summarizer import parse_ai_affected_products_json

SAMPLE_BOHO_SPRING_HTML = """
<html><body>
<table>
  <tr><th>취약점</th><th>제품명</th><th>영향받는 버전</th><th>해결 버전</th></tr>
  <tr>
    <td rowspan="2">CVE-2026-59414</td>
    <td rowspan="2">Spring Boot</td>
    <td>4.1.0 이상 4.1.2 이하</td>
    <td>4.1.3, 4.1.2.1(Enterprise)</td>
  </tr>
  <tr>
    <td>2.7.35 이하</td>
    <td>2.7.36(Enterprise)</td>
  </tr>
  <tr>
    <td>CVE-2026-59411</td>
    <td>Spring Framework</td>
    <td>6.2.0 이상 6.2.5 미만</td>
    <td>6.2.5 이상</td>
  </tr>
</table>
</body></html>
"""


def test_parse_korean_version_cell():
    r1 = parse_korean_version_cell("3.5.0 이상 3.5.10 미만")
    assert r1[0]["versionStartIncluding"] == "3.5.0"
    assert r1[0]["versionEndExcluding"] == "3.5.10"

    r2 = parse_korean_version_cell("4.1.0 이상 4.1.2 이하")
    assert r2[0]["versionStartIncluding"] == "4.1.0"
    assert r2[0]["versionEndIncluding"] == "4.1.2"

    r3 = parse_korean_version_cell("2.7.35 이하")
    assert r3[0]["versionEndIncluding"] == "2.7.35"


def test_parse_boho_table_with_rowspan_and_match_spring_boot(client):
    products = parse_boho_affected_table(SAMPLE_BOHO_SPRING_HTML, cve_id="CVE-2026-59414")
    assert len(products) == 2
    assert products[0]["product"] == "spring-boot"
    assert products[0]["versionStartIncluding"] == "4.1.0"
    assert products[0]["versionEndIncluding"] == "4.1.2"
    assert products[0]["fixed_version"] == "4.1.3, 4.1.2.1(Enterprise)"

    # Register app-svc with spring-boot-4.1.1 and verify exact BoHoNaRa fixed_version appears in guidance!
    client.post("/api/assets", json={"tag": "app-svc", "rpm_text": "spring-boot-4.1.1"})
    cve = {
        "cve_id": "CVE-2026-59414",
        "description": "Spring Boot vulnerability",
        "affected_products": products,
    }
    impacts = match_cve_against_assets(cve)
    assert len(impacts) == 1
    report = format_asset_impact_report(impacts)
    assert "app-svc: spring-boot-4.1.1 사용중 (4.1.0 <= 4.1.1 <= 4.1.2)" in report
    assert "4.1.3, 4.1.2.1(Enterprise) 업데이트 필요" in report


def test_parse_ai_affected_products_json():
    raw = """```json
    [{"product": "OpenSSL", "product_display": "OpenSSL", "versionStartIncluding": "3.5.0", "versionEndExcluding": "3.5.10", "fixed_version": "3.5.10"}]
    ```"""
    parsed = parse_ai_affected_products_json(raw)
    assert len(parsed) == 1
    assert parsed[0]["product"] == "openssl"
    assert parsed[0]["versionEndExcluding"] == "3.5.10"
    assert parsed[0]["fixed_version"] == "3.5.10"
