from __future__ import annotations

import fnmatch
import re
from typing import Any, Callable, Iterable

MAX_TRIAGE_PATTERN_LEN = 200
MAX_UNBOUNDED_QUANTIFIERS = 5
VALID_MATCH_MODES = {"auto", "wildcard", "regex", "contains"}

_BRACE_QUANT_RE = re.compile(r"^\{(?:\d+(?:,\d*)?|,\d+)\}")
_WORD_SPLIT_RE = re.compile(r"[\s,;:()\[\]<>\"'|/]+")
_REDOS_ERR_MSG = "안전하지 않은 정규식 패턴(중첩 수량자/중복 분기)입니다."


def _validate_safe_regex(expr: str) -> None:
    """Reject empty/oversized regexes and catastrophic backtracking shapes (nested/chained quantifiers or alternations)."""
    if not expr:
        raise ValueError("정규식 패턴이 비어 있습니다.")
    if len(expr) > MAX_TRIAGE_PATTERN_LEN:
        raise ValueError("패턴은 최대 200자까지 입력할 수 있습니다.")

    stack: list[dict[str, Any]] = []
    last_closed_group: dict[str, Any] | None = None
    prev_was_quantifier = False
    prev_was_lazy = False

    prev_finished_atom: str | None = None
    prev_finished_unbounded = False
    curr_atom: str | None = None
    curr_unbounded = False
    unbounded_count = 0

    n = len(expr)
    i = 0
    while i < n:
        ch = expr[i]

        if ch == "\\":
            atom = expr[i : i + 2]
            i += 2
            prev_finished_atom = curr_atom
            prev_finished_unbounded = curr_unbounded
            curr_atom = atom
            curr_unbounded = False
            last_closed_group = None
            prev_was_quantifier = False
            prev_was_lazy = False
            continue

        if ch == "[":
            start = i
            i += 1
            if i < n and expr[i] == "^":
                i += 1
            if i < n and expr[i] == "]":
                i += 1
            while i < n:
                c = expr[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "]":
                    i += 1
                    break
                i += 1
            prev_finished_atom = curr_atom
            prev_finished_unbounded = curr_unbounded
            curr_atom = expr[start:i]
            curr_unbounded = False
            last_closed_group = None
            prev_was_quantifier = False
            prev_was_lazy = False
            continue

        if ch == "(":
            prev_finished_atom = curr_atom
            prev_finished_unbounded = curr_unbounded
            stack.append(
                {
                    "has_inner_quantifier": False,
                    "has_inner_alternation": False,
                    "start_idx": i,
                    "prev_atom": prev_finished_atom,
                    "prev_unbounded": prev_finished_unbounded,
                }
            )
            curr_atom = None
            curr_unbounded = False
            last_closed_group = None
            prev_was_quantifier = False
            prev_was_lazy = False
            i += 1
            # Skip non-quantifier group extension prefixes such as (?:...), (?=...), (?!...), (?<=...), (?<!...), (?P<name>...)
            if i < n and expr[i] == "?":
                if expr.startswith("?<=", i) or expr.startswith("?<!", i):
                    i += 3
                elif expr.startswith("?P<", i):
                    end_gt = expr.find(">", i + 3)
                    i = (end_gt + 1) if end_gt != -1 else (i + 3)
                elif i + 1 < n and expr[i + 1] in {":", "=", "!"}:
                    i += 2
                else:
                    # Inline flag group like (?i) or (?i:...)
                    j = i + 1
                    while j < n and expr[j] in "aiLmsux-":
                        j += 1
                    if j < n and expr[j] == ":":
                        i = j + 1
                    else:
                        i += 1
            continue

        if ch == ")":
            if not stack:
                prev_finished_atom = curr_atom
                prev_finished_unbounded = curr_unbounded
                curr_atom = None
                curr_unbounded = False
                last_closed_group = None
                prev_was_quantifier = False
                prev_was_lazy = False
                i += 1
                continue
            closed = stack.pop()
            if stack:
                if closed["has_inner_quantifier"]:
                    stack[-1]["has_inner_quantifier"] = True
                if closed["has_inner_alternation"]:
                    stack[-1]["has_inner_alternation"] = True
            prev_finished_atom = closed["prev_atom"]
            prev_finished_unbounded = closed["prev_unbounded"]
            curr_atom = expr[closed["start_idx"] : i + 1]
            curr_unbounded = False
            last_closed_group = closed
            prev_was_quantifier = False
            prev_was_lazy = False
            i += 1
            continue

        if ch == "|":
            if stack:
                stack[-1]["has_inner_alternation"] = True
            prev_finished_atom = None
            prev_finished_unbounded = False
            curr_atom = None
            curr_unbounded = False
            last_closed_group = None
            prev_was_quantifier = False
            prev_was_lazy = False
            i += 1
            continue

        if ch in {"^", "$"}:
            prev_finished_atom = curr_atom
            prev_finished_unbounded = curr_unbounded
            curr_atom = None
            curr_unbounded = False
            last_closed_group = None
            prev_was_quantifier = False
            prev_was_lazy = False
            i += 1
            continue

        brace_match = _BRACE_QUANT_RE.match(expr[i:]) if ch == "{" else None
        is_quant = ch in {"+", "*", "?"} or (brace_match is not None)
        if is_quant:
            if prev_was_quantifier:
                if ch == "?" and not prev_was_lazy:
                    prev_was_lazy = True
                    i += 1
                    continue
                raise ValueError(_REDOS_ERR_MSG)

            if last_closed_group is not None and (ch in {"+", "*"} or brace_match is not None):
                if last_closed_group["has_inner_quantifier"] or last_closed_group["has_inner_alternation"]:
                    raise ValueError(_REDOS_ERR_MSG)

            if ch in {"+", "*"}:
                is_unbounded = True
            elif brace_match is not None:
                brace_str = brace_match.group(0)
                lo_s, sep, hi_s = brace_str[1:-1].partition(",")
                is_unbounded = sep == "," and (not hi_s or lo_s != hi_s)
            else:
                is_unbounded = False
            if is_unbounded:
                unbounded_count += 1
                if unbounded_count > MAX_UNBOUNDED_QUANTIFIERS:
                    raise ValueError(_REDOS_ERR_MSG)
                if prev_finished_unbounded and curr_atom is not None and prev_finished_atom is not None:
                    if prev_finished_atom == curr_atom or prev_finished_atom == "." or curr_atom == ".":
                        raise ValueError(_REDOS_ERR_MSG)
                curr_unbounded = True
            else:
                curr_unbounded = False

            if stack:
                stack[-1]["has_inner_quantifier"] = True
            last_closed_group = None
            prev_was_quantifier = True
            prev_was_lazy = False
            i += len(brace_match.group(0)) if brace_match is not None else 1
            continue

        prev_finished_atom = curr_atom
        prev_finished_unbounded = curr_unbounded
        curr_atom = ch.lower() if ch.isalpha() else ch
        curr_unbounded = False
        last_closed_group = None
        prev_was_quantifier = False
        prev_was_lazy = False
        i += 1


def _resolve_match_mode(pattern: str, mode: str) -> str:
    pat = (pattern or "").strip()
    if mode == "regex" or (mode == "auto" and len(pat) >= 2 and pat.startswith("/") and pat.endswith("/")):
        return "regex"
    if mode == "wildcard" or (mode == "auto" and ("*" in pat or "?" in pat)):
        return "wildcard"
    return "contains"


def match_asset_tags_by_pattern(tags: list[str], pattern: str, mode: str = "auto") -> list[str]:
    """Match asset tags using auto/wildcard/regex/contains with length and ReDoS guards."""
    if mode not in VALID_MATCH_MODES:
        raise ValueError(f"지원하지 않는 패턴 모드입니다: {mode}")

    pat = (pattern or "").strip()
    if len(pat) > MAX_TRIAGE_PATTERN_LEN:
        raise ValueError("패턴은 최대 200자까지 입력할 수 있습니다.")

    deduped: list[str] = []
    seen: set[str] = set()
    for raw_tag in tags or []:
        t = str(raw_tag).strip()
        if t and t not in seen:
            seen.add(t)
            deduped.append(t)

    if not pat:
        return deduped

    resolved_mode = _resolve_match_mode(pat, mode)
    if resolved_mode == "regex":
        expr = pat[1:-1] if (mode == "auto" and pat.startswith("/") and pat.endswith("/")) else pat
        _validate_safe_regex(expr)
        try:
            compiled = re.compile(expr, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"올바르지 않은 정규식 패턴입니다: {exc}") from exc
        return [t for t in deduped if compiled.search(t)]

    if resolved_mode == "wildcard":
        pat_low = pat.lower()
        return [t for t in deduped if fnmatch.fnmatchcase(t.lower(), pat_low)]

    pat_low = pat.lower()
    return [t for t in deduped if pat_low in t.lower()]


def build_search_query_matcher(
    raw_query: str,
) -> Callable[[Iterable[str], Iterable[str]], bool]:
    """Compile a search box query supporting plain substring, wildcard (*, ?), and /regex/ syntax.

    - `tokens`: short identifiers such as CVE IDs, asset tags (`gpu-ccvm`, `gpu1`), package names.
    - `texts`: free-form prose such as titles or summaries (in wildcard mode, matches full text or individual words).
    Invalid or mid-typing `/regex/` expressions return a safe non-matching predicate instead of raising.
    """
    q = (raw_query or "").strip()
    if not q:
        return lambda _tokens=(), _texts=(): True
    if len(q) > MAX_TRIAGE_PATTERN_LEN:
        return lambda _tokens=(), _texts=(): False

    mode = _resolve_match_mode(q, "auto")
    if mode == "regex":
        expr = q[1:-1]
        try:
            _validate_safe_regex(expr)
            compiled = re.compile(expr, re.IGNORECASE)
        except (ValueError, re.error):
            return lambda _tokens=(), _texts=(): False

        def _match_regex(tokens: Iterable[str] = (), texts: Iterable[str] = ()) -> bool:
            for tok in tokens:
                if tok and compiled.search(str(tok)):
                    return True
            for txt in texts:
                if txt and compiled.search(str(txt)):
                    return True
            return False

        return _match_regex

    if mode == "wildcard":
        pat_low = q.lower()

        def _match_wildcard(tokens: Iterable[str] = (), texts: Iterable[str] = ()) -> bool:
            for tok in tokens:
                if tok and fnmatch.fnmatchcase(str(tok).lower(), pat_low):
                    return True
            for txt in texts:
                if not txt:
                    continue
                low_txt = str(txt).lower()
                if fnmatch.fnmatchcase(low_txt, pat_low):
                    return True
                for word in _WORD_SPLIT_RE.split(low_txt):
                    if word and fnmatch.fnmatchcase(word, pat_low):
                        return True
            return False

        return _match_wildcard

    q_low = q.lower()

    def _match_contains(tokens: Iterable[str] = (), texts: Iterable[str] = ()) -> bool:
        for tok in tokens:
            if tok and q_low in str(tok).lower():
                return True
        for txt in texts:
            if txt and q_low in str(txt).lower():
                return True
        return False

    return _match_contains
