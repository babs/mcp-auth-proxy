#!/usr/bin/env python3
"""Verify built Hugo HTML output for baseURL escapes, dead links, fragments, and H1 count."""

from __future__ import annotations

import argparse
import sys
import urllib.parse
from html.parser import HTMLParser
from pathlib import Path

IGNORED_SCHEMES = ("mailto:", "tel:", "javascript:", "data:")
CHECKED_LINK_RELS = ("stylesheet", "icon", "apple-touch-icon", "alternate", "preload", "manifest")


class PageAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []
        self.srcs: list[str] = []
        self.ids: set[str] = set()
        self.h1_count: int = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k: v for k, v in attrs if v is not None}
        if "id" in attr_map:
            self.ids.add(attr_map["id"])
        if tag == "a" and "href" in attr_map:
            self.hrefs.append(attr_map["href"])
        if tag in ("img", "script", "source") and "src" in attr_map:
            self.srcs.append(attr_map["src"])
        if tag in ("img", "source") and "srcset" in attr_map:
            for item in attr_map["srcset"].split(","):
                parts = item.strip().split()
                if parts:
                    self.srcs.append(parts[0])
        if tag == "link" and "href" in attr_map:
            rel = attr_map.get("rel", "").lower().split()
            if any(r in rel for r in CHECKED_LINK_RELS):
                self.hrefs.append(attr_map["href"])
        if tag == "h1":
            self.h1_count += 1


def page_public_url(base_url: str, page_rel: str) -> str:
    """Return the canonical public URL of a generated HTML file (e.g. /docs/index.html -> .../mcp-auth-proxy/docs/)."""
    base = base_url.rstrip("/") + "/"
    rel = page_rel.lstrip("/")
    if rel == "index.html":
        return base
    if rel.endswith("/index.html"):
        return base + rel[: -len("index.html")]
    return base + rel


def resolve_local(
    public_dir: Path,
    base_origin: tuple[str, str],
    base_path: str,
    public_url: str,
    page_rel: str,
    ref: str,
) -> tuple[str | None, str, str | None]:
    """Resolve ref against public_url and validate same-origin paths stay inside base_path and exist."""
    ref_stripped = ref.strip()
    if not ref_stripped or ref_stripped.lower().startswith(IGNORED_SCHEMES):
        return None, "", None

    if ref_stripped.startswith("#"):
        return page_rel, ref_stripped[1:], None

    joined = urllib.parse.urljoin(public_url, ref_stripped)
    parsed = urllib.parse.urlsplit(joined)
    if (parsed.scheme.lower(), parsed.netloc.lower()) != base_origin:
        return None, "", None

    path = parsed.path or "/"
    frag = parsed.fragment

    if base_path:
        if path == base_path:
            rel_path = "/"
        elif path.startswith(base_path + "/"):
            rel_path = path[len(base_path) :]
        else:
            return None, frag, f"path escapes base path {base_path!r}: {ref} -> {joined}"
    else:
        rel_path = path

    rel_clean = urllib.parse.unquote(rel_path).lstrip("/")
    cand_file = public_dir / rel_clean
    if cand_file.is_file():
        return "/" + cand_file.relative_to(public_dir).as_posix(), frag, None

    cand_index = public_dir / rel_clean / "index.html"
    if cand_index.is_file():
        return "/" + cand_index.relative_to(public_dir).as_posix(), frag, None

    return None, frag, f"missing target {rel_path!r} (from {ref} -> {joined})"


def audit_site(public_dir: Path, base_url: str) -> list[str]:
    parsed_base = urllib.parse.urlsplit(base_url)
    base_origin = (parsed_base.scheme.lower(), parsed_base.netloc.lower())
    base_path = parsed_base.path.rstrip("/")
    pages: dict[str, PageAuditParser] = {}

    for html_file in sorted(public_dir.rglob("*.html")):
        rel = "/" + html_file.relative_to(public_dir).as_posix()
        parser = PageAuditParser()
        parser.feed(html_file.read_text(encoding="utf-8"))
        pages[rel] = parser

    if not pages:
        return [f"no HTML files found under {public_dir}"]

    errors: list[str] = []
    for rel, parsed_page in pages.items():
        if rel != "/404.html" and parsed_page.h1_count != 1:
            errors.append(f"{rel}: expected 1 <h1>, found {parsed_page.h1_count}")

        pub_url = page_public_url(base_url, rel)

        for href in parsed_page.hrefs:
            target, frag, err = resolve_local(public_dir, base_origin, base_path, pub_url, rel, href)
            if err:
                errors.append(f"{rel}: href {err}")
                continue
            if target and frag and target in pages and frag not in pages[target].ids:
                errors.append(f"{rel}: missing fragment #{frag} in {target} (from {href})")

        for src in parsed_page.srcs:
            _, _, err = resolve_local(public_dir, base_origin, base_path, pub_url, rel, src)
            if err:
                errors.append(f"{rel}: src {err}")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public", type=Path, required=True, help="Path to built Hugo public/ directory")
    parser.add_argument("--base-url", required=True, help="Configured Hugo baseURL")
    args = parser.parse_args()

    errors = audit_site(args.public.resolve(), args.base_url)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"HTML audit failed with {len(errors)} error(s).", file=sys.stderr)
        return 1

    html_count = sum(1 for _ in args.public.rglob("*.html"))
    print(f"HTML audit passed ({html_count} pages, baseURL={args.base_url}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
