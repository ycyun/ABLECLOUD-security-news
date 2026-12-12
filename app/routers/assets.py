from __future__ import annotations

import asyncio
import csv
import io
import json
import re
import sqlite3
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from pydantic import BaseModel, Field

from app.database import db, utc_now_iso
from app.services.activity_logger import record_audit_log
from app.services.asset_matcher import rescan_all_articles
from app.services.cve_service import count_impacted_cves_with_triage
from app.services.pattern_matcher import build_search_query_matcher
from app.services.rpm_parser import get_search_terms, parse_rpm_list
from app.security import read_upload_with_limit, require_auth, sanitize_csv_cell

router = APIRouter(prefix="/api/assets", tags=["assets"], dependencies=[Depends(require_auth)])

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._\-\uac00-\ud7a3]+")


def _safe_file_stem(name: str) -> str:
    cleaned = _SAFE_FILENAME_RE.sub("_", (name or "asset").strip()).strip("._")
    return cleaned or "asset"


def _attachment_response(content: bytes, media_type: str, filename: str) -> Response:
    ascii_fallback = re.sub(r"[^A-Za-z0-9._-]", "_", filename) or "export.txt"
    encoded = quote(filename)
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}",
        },
    )


class AssetProfileCreate(BaseModel):
    tag: str = Field(..., min_length=1, max_length=80)
    description: str = Field(default="", max_length=300)
    enabled: bool = True
    rpm_text: str = Field(default="", max_length=2_000_000)


class AssetProfileUpdate(BaseModel):
    tag: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=300)
    enabled: bool | None = None


class RpmImportRequest(BaseModel):
    rpm_text: str = Field(..., min_length=1, max_length=2_000_000)
    replace_existing: bool = True


class RpmPreviewRequest(BaseModel):
    rpm_text: str = Field(default="", max_length=2_000_000)


def _replace_profile_packages(profile_id: int, rpm_text: str, replace_existing: bool = True) -> int:
    parsed = parse_rpm_list(rpm_text)
    now = utc_now_iso()
    with db.connection() as conn:
        if replace_existing:
            conn.execute("DELETE FROM asset_packages WHERE profile_id = ?", (profile_id,))
        for pkg in parsed:
            conn.execute(
                """
                INSERT INTO asset_packages (
                    profile_id, raw_line, package_name, normalized_product, version, release, arch
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    profile_id,
                    pkg.raw_line,
                    pkg.package_name,
                    pkg.normalized_product,
                    pkg.version,
                    pkg.release,
                    pkg.arch,
                ),
            )
        cnt = conn.execute("SELECT COUNT(*) AS c FROM asset_packages WHERE profile_id = ?", (profile_id,)).fetchone()["c"]
        conn.execute(
            "UPDATE asset_profiles SET package_count = ?, updated_at = ? WHERE id = ?",
            (cnt, now, profile_id),
        )
    return cnt


@router.get("")
def list_asset_profiles() -> list[dict[str, Any]]:
    triage_stats = count_impacted_cves_with_triage()
    total_by_tag = triage_stats["total_by_tag"]
    unresolved_by_tag = triage_stats["unresolved_by_tag"]
    resolved_by_tag = triage_stats["resolved_by_tag"]
    with db.connection() as conn:
        rows = conn.execute("SELECT * FROM asset_profiles ORDER BY tag ASC").fetchall()
        cnt_rows = conn.execute(
            """
            SELECT json_extract(je.value, '$.tag') AS tag, COUNT(DISTINCT a.id) AS c
            FROM articles a,
                 json_each(CASE WHEN json_valid(a.affected_assets_json) THEN a.affected_assets_json ELSE '[]' END) AS je
            GROUP BY tag
            """
        ).fetchall()
        article_counts = {r["tag"]: r["c"] for r in cnt_rows if r["tag"]}
        results: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["enabled"] = bool(d["enabled"])
            tag = d["tag"]
            d["impacted_article_count"] = article_counts.get(tag, 0)
            d["impacted_cve_count"] = total_by_tag.get(tag, 0)
            d["unresolved_cve_count"] = unresolved_by_tag.get(tag, 0)
            d["resolved_cve_count"] = resolved_by_tag.get(tag, 0)
            results.append(d)
    return results


@router.post("/preview-rpm")
def preview_rpm_parse(body: RpmPreviewRequest) -> dict[str, Any]:
    parsed = parse_rpm_list(body.rpm_text)
    products = sorted({p.normalized_product for p in parsed if get_search_terms(p.normalized_product)})
    return {
        "total_packages": len(parsed),
        "trackable_products_count": len(products),
        "sample_products": products[:30],
        "sample_packages": [
            {
                "raw_line": p.raw_line,
                "package_name": p.package_name,
                "normalized_product": p.normalized_product,
                "version": p.version,
                "arch": p.arch,
                "search_terms": get_search_terms(p.normalized_product),
            }
            for p in parsed[:25]
        ],
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_asset_profile(
    body: AssetProfileCreate,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    tag = body.tag.strip()
    now = utc_now_iso()
    try:
        with db.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO asset_profiles (tag, description, enabled, package_count, created_at, updated_at)
                VALUES (?, ?, ?, 0, ?, ?)
                """,
                (tag, body.description.strip(), 1 if body.enabled else 0, now, now),
            )
            profile_id = cur.lastrowid
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"자산 태그를 생성할 수 없습니다(중복 태그 확인): {exc}") from exc

    pkg_count = 0
    rescan_info = None
    if body.rpm_text.strip():
        pkg_count = _replace_profile_packages(profile_id, body.rpm_text, replace_existing=True)
        rescan_info = rescan_all_articles()

    with db.connection() as conn:
        row = conn.execute("SELECT * FROM asset_profiles WHERE id = ?", (profile_id,)).fetchone()
    d = dict(row)
    d["enabled"] = bool(d["enabled"])
    d["package_count"] = pkg_count
    if rescan_info:
        d["rescan"] = rescan_info
    record_audit_log(
        action="asset.create",
        resource_type="asset",
        resource_id=profile_id,
        resource_name=tag,
        user_ctx=user_ctx,
        request=request,
        details={"package_count": pkg_count, "enabled": d["enabled"]},
    )
    return d


@router.put("/{profile_id}")
def update_asset_profile(
    profile_id: int,
    body: AssetProfileUpdate,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    if body.tag is not None and not body.tag.strip():
        raise HTTPException(status_code=400, detail="자산 태그명은 비워둘 수 없습니다.")

    now = utc_now_iso()
    rename_refs: dict[str, int] = {"channels_updated": 0, "triage_updated": 0}
    with db.connection() as conn:
        existing = conn.execute("SELECT * FROM asset_profiles WHERE id = ?", (profile_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="자산 태그를 찾을 수 없습니다.")
        old_tag = existing["tag"]
        new_tag = body.tag.strip() if body.tag is not None else old_tag
        desc = body.description.strip() if body.description is not None else existing["description"]
        enabled = (1 if body.enabled else 0) if body.enabled is not None else existing["enabled"]

        if new_tag != old_tag:
            dup = conn.execute(
                "SELECT id FROM asset_profiles WHERE tag = ? AND id != ?",
                (new_tag, profile_id),
            ).fetchone()
            if dup:
                raise HTTPException(status_code=400, detail=f"이미 존재하는 자산 태그입니다: {new_tag}")

        try:
            conn.execute(
                "UPDATE asset_profiles SET tag = ?, description = ?, enabled = ?, updated_at = ? WHERE id = ?",
                (new_tag, desc, enabled, now, profile_id),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=400, detail=f"자산 태그를 수정할 수 없습니다(중복 태그 확인): {exc}") from exc

        if new_tag != old_tag:
            rename_refs = db.rename_asset_tag_references(conn, old_tag, new_tag, now)

        row = conn.execute("SELECT * FROM asset_profiles WHERE id = ?", (profile_id,)).fetchone()

    rescan_all_articles()
    d = dict(row)
    d["enabled"] = bool(d["enabled"])
    audit_details: dict[str, Any] = {"enabled": d["enabled"], "description": d["description"]}
    if new_tag != old_tag:
        audit_details["renamed_from"] = old_tag
        audit_details["channels_updated"] = rename_refs["channels_updated"]
        audit_details["triage_updated"] = rename_refs["triage_updated"]
    record_audit_log(
        action="asset.update",
        resource_type="asset",
        resource_id=profile_id,
        resource_name=d["tag"],
        user_ctx=user_ctx,
        request=request,
        details=audit_details,
    )
    return d


@router.delete("/{profile_id}")
def delete_asset_profile(
    profile_id: int,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        existing = conn.execute("SELECT tag, package_count FROM asset_profiles WHERE id = ?", (profile_id,)).fetchone()
        cur = conn.execute("DELETE FROM asset_profiles WHERE id = ?", (profile_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="자산 태그를 찾을 수 없습니다.")
    rescan_all_articles()
    record_audit_log(
        action="asset.delete",
        resource_type="asset",
        resource_id=profile_id,
        resource_name=existing["tag"] if existing else f"asset#{profile_id}",
        user_ctx=user_ctx,
        request=request,
        details={"package_count": existing["package_count"] if existing else 0},
    )
    return {"ok": True}


@router.post("/{profile_id}/import-rpm")
def import_rpm_packages(
    profile_id: int,
    body: RpmImportRequest,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        existing = conn.execute("SELECT id, tag FROM asset_profiles WHERE id = ?", (profile_id,)).fetchone()
    if not existing:
        raise HTTPException(status_code=404, detail="자산 태그를 찾을 수 없습니다.")

    count = _replace_profile_packages(profile_id, body.rpm_text, replace_existing=body.replace_existing)
    rescan = rescan_all_articles()
    record_audit_log(
        action="asset.import_packages",
        resource_type="asset",
        resource_id=profile_id,
        resource_name=existing["tag"],
        user_ctx=user_ctx,
        request=request,
        details={"package_count": count, "replace_existing": body.replace_existing},
    )
    return {"ok": True, "profile_id": profile_id, "tag": existing["tag"], "package_count": count, "rescan": rescan}


@router.get("/{profile_id}/packages")
def list_profile_packages(
    profile_id: int,
    search: str = Query(default=""),
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[dict[str, Any]]:
    with db.connection() as conn:
        exists = conn.execute("SELECT id FROM asset_profiles WHERE id = ?", (profile_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="자산 태그를 찾을 수 없습니다.")
        raw_search = search.strip()
        is_pattern_search = bool(
            raw_search
            and (
                "*" in raw_search
                or "?" in raw_search
                or (len(raw_search) >= 2 and raw_search.startswith("/") and raw_search.endswith("/"))
            )
        )
        if is_pattern_search:
            all_rows = conn.execute(
                """
                SELECT * FROM asset_packages
                WHERE profile_id = ?
                ORDER BY normalized_product ASC, package_name ASC
                """,
                (profile_id,),
            ).fetchall()
            matcher = build_search_query_matcher(raw_search)
            rows = [
                r
                for r in all_rows
                if matcher((r["package_name"], r["normalized_product"], r["raw_line"]), ())
            ][:limit]
        elif raw_search:
            like = f"%{raw_search}%"
            rows = conn.execute(
                """
                SELECT * FROM asset_packages
                WHERE profile_id = ? AND (package_name LIKE ? OR normalized_product LIKE ? OR raw_line LIKE ?)
                ORDER BY normalized_product ASC, package_name ASC
                LIMIT ?
                """,
                (profile_id, like, like, like, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM asset_packages
                WHERE profile_id = ?
                ORDER BY normalized_product ASC, package_name ASC
                LIMIT ?
                """,
                (profile_id, limit),
            ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["search_terms"] = get_search_terms(d["normalized_product"])
        out.append(d)
    return out


@router.post("/rescan")
def rescan_articles_endpoint(
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    res = rescan_all_articles()
    record_audit_log(
        action="asset.rescan",
        resource_type="asset",
        resource_name="전체 공지 자산 영향 재스캔",
        user_ctx=user_ctx,
        request=request,
        details=res,
    )
    return {"ok": True, **res}


@router.get("/export/all")
def export_all_assets(format: str = Query(default="json", pattern="^(json|csv)$")) -> Response:
    with db.connection() as conn:
        profiles = conn.execute("SELECT * FROM asset_profiles ORDER BY tag ASC").fetchall()
        bundle: list[dict[str, Any]] = []
        for p in profiles:
            pkgs = conn.execute(
                """
                SELECT raw_line, package_name, normalized_product, version, release, arch
                FROM asset_packages
                WHERE profile_id = ?
                ORDER BY normalized_product ASC, package_name ASC
                """,
                (p["id"],),
            ).fetchall()
            bundle.append(
                {
                    "tag": p["tag"],
                    "description": p["description"],
                    "enabled": bool(p["enabled"]),
                    "package_count": p["package_count"],
                    "updated_at": p["updated_at"],
                    "packages": [dict(r) for r in pkgs],
                }
            )

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["tag", "description", "normalized_product", "package_name", "version", "release", "arch", "raw_line"])
        for item in bundle:
            for pkg in item["packages"]:
                writer.writerow(
                    [
                        sanitize_csv_cell(item["tag"]),
                        sanitize_csv_cell(item["description"]),
                        sanitize_csv_cell(pkg["normalized_product"]),
                        sanitize_csv_cell(pkg["package_name"]),
                        sanitize_csv_cell(pkg["version"]),
                        sanitize_csv_cell(pkg["release"]),
                        sanitize_csv_cell(pkg["arch"]),
                        sanitize_csv_cell(pkg["raw_line"]),
                    ]
                )
        return _attachment_response(
            buf.getvalue().encode("utf-8-sig"),
            "text/csv; charset=utf-8",
            "vulnwatch_assets_all.csv",
        )

    payload = {"exported_at": utc_now_iso(), "profile_count": len(bundle), "profiles": bundle}
    return _attachment_response(
        json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
        "application/json; charset=utf-8",
        "vulnwatch_assets_backup.json",
    )


@router.post("/import/all")
async def import_all_assets(
    request: Request,
    file: UploadFile = File(...),
    mode: str = Form(default="merge"),
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    """Import asset profiles from a JSON file exported by /api/assets/export/all or /{id}/export?format=json."""
    if mode not in {"merge", "replace"}:
        raise HTTPException(status_code=400, detail="mode는 'merge' 또는 'replace'여야 합니다.")

    raw = await read_upload_with_limit(file, 50 * 1024 * 1024)
    if not raw:
        raise HTTPException(status_code=400, detail="유효한 JSON 파일을 업로드해 주세요 (최대 50MB).")

    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"JSON 파싱 실패: {exc}") from exc

    # Support both full bundle {"profiles": [...]} and single-asset export {"tag": ..., "packages": [...]}
    if isinstance(data, dict) and isinstance(data.get("profiles"), list):
        profiles_in = data["profiles"]
    elif isinstance(data, dict) and data.get("tag") and isinstance(data.get("packages"), list):
        profiles_in = [data]
    elif isinstance(data, list):
        profiles_in = data
    else:
        raise HTTPException(status_code=400, detail="지원하지 않는 자산 JSON 형식입니다.")

    now = utc_now_iso()
    imported_profiles = 0
    imported_packages = 0

    with db.connection() as conn:
        if mode == "replace":
            conn.execute("DELETE FROM asset_profiles")

        for item in profiles_in:
            if not isinstance(item, dict):
                continue
            tag = str(item.get("tag") or "").strip()
            if not tag:
                continue
            desc = str(item.get("description") or "").strip()
            enabled = 1 if item.get("enabled", True) else 0

            existing = conn.execute("SELECT id FROM asset_profiles WHERE tag = ?", (tag,)).fetchone()
            if existing:
                profile_id = existing["id"]
                conn.execute(
                    "UPDATE asset_profiles SET description = ?, enabled = ?, updated_at = ? WHERE id = ?",
                    (desc, enabled, now, profile_id),
                )
                conn.execute("DELETE FROM asset_packages WHERE profile_id = ?", (profile_id,))
            else:
                cur = conn.execute(
                    """
                    INSERT INTO asset_profiles (tag, description, enabled, package_count, created_at, updated_at)
                    VALUES (?, ?, ?, 0, ?, ?)
                    """,
                    (tag, desc, enabled, now, now),
                )
                profile_id = cur.lastrowid

            # Prefer re-parsing raw lines through current rpm_parser so normalization stays up to date
            raw_lines: list[str] = []
            if isinstance(item.get("packages"), list):
                for pkg in item["packages"]:
                    if isinstance(pkg, dict) and pkg.get("raw_line"):
                        raw_lines.append(str(pkg["raw_line"]))
                    elif isinstance(pkg, str) and pkg.strip():
                        raw_lines.append(pkg.strip())
            elif isinstance(item.get("rpm_text"), str):
                raw_lines = item["rpm_text"].splitlines()

            parsed = parse_rpm_list("\n".join(raw_lines))
            for pkg in parsed:
                conn.execute(
                    """
                    INSERT INTO asset_packages (
                        profile_id, raw_line, package_name, normalized_product, version, release, arch
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        profile_id,
                        pkg.raw_line,
                        pkg.package_name,
                        pkg.normalized_product,
                        pkg.version,
                        pkg.release,
                        pkg.arch,
                    ),
                )

            conn.execute(
                "UPDATE asset_profiles SET package_count = ?, updated_at = ? WHERE id = ?",
                (len(parsed), now, profile_id),
            )
            imported_profiles += 1
            imported_packages += len(parsed)

    rescan = await asyncio.to_thread(rescan_all_articles)
    record_audit_log(
        action="asset.import_all",
        resource_type="asset",
        resource_name=file.filename or "assets.json",
        user_ctx=user_ctx,
        request=request,
        details={"mode": mode, "imported_profiles": imported_profiles, "imported_packages": imported_packages},
    )
    return {
        "ok": True,
        "mode": mode,
        "imported_profiles": imported_profiles,
        "imported_packages": imported_packages,
        "rescan": rescan,
    }


@router.get("/{profile_id}/export")
def export_single_asset(
    profile_id: int,
    format: str = Query(default="txt", pattern="^(txt|csv|json)$"),
) -> Response:
    with db.connection() as conn:
        prof = conn.execute("SELECT * FROM asset_profiles WHERE id = ?", (profile_id,)).fetchone()
        if not prof:
            raise HTTPException(status_code=404, detail="자산 태그를 찾을 수 없습니다.")
        pkgs = conn.execute(
            """
            SELECT raw_line, package_name, normalized_product, version, release, arch
            FROM asset_packages
            WHERE profile_id = ?
            ORDER BY package_name ASC, version ASC
            """,
            (profile_id,),
        ).fetchall()

    stem = _safe_file_stem(prof["tag"])
    pkg_dicts = [dict(r) for r in pkgs]

    if format == "txt":
        content = "\n".join(p["raw_line"] for p in pkg_dicts)
        if content:
            content += "\n"
        return _attachment_response(
            content.encode("utf-8"),
            "text/plain; charset=utf-8",
            f"{stem}_rpm_qa.txt",
        )

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["tag", "normalized_product", "package_name", "version", "release", "arch", "raw_line"])
        for pkg in pkg_dicts:
            writer.writerow(
                [
                    sanitize_csv_cell(prof["tag"]),
                    sanitize_csv_cell(pkg["normalized_product"]),
                    sanitize_csv_cell(pkg["package_name"]),
                    sanitize_csv_cell(pkg["version"]),
                    sanitize_csv_cell(pkg["release"]),
                    sanitize_csv_cell(pkg["arch"]),
                    sanitize_csv_cell(pkg["raw_line"]),
                ]
            )
        return _attachment_response(
            buf.getvalue().encode("utf-8-sig"),
            "text/csv; charset=utf-8",
            f"{stem}_packages.csv",
        )

    payload = {
        "exported_at": utc_now_iso(),
        "tag": prof["tag"],
        "description": prof["description"],
        "enabled": bool(prof["enabled"]),
        "package_count": prof["package_count"],
        "updated_at": prof["updated_at"],
        "packages": pkg_dicts,
    }
    return _attachment_response(
        json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
        "application/json; charset=utf-8",
        f"{stem}_asset.json",
    )
