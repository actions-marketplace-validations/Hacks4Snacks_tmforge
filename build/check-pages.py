import argparse
import json
import os
from functools import cache
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.links: list[str] = []
        self.canonical: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if anchor := values.get("id"):
            self.ids.add(anchor)
        if tag == "link" and values.get("rel") == "canonical":
            self.canonical = values.get("href")
        for attr in ("href", "src"):
            if target := values.get(attr):
                self.links.append(target)


@cache
def read_page(path: Path) -> Page:
    page = Page()
    page.feed(path.read_text(encoding="utf-8"))
    page.close()
    return page


def check_site(docs: Path, docs_url: str, with_studio: bool) -> None:
    docs_url = docs_url.rstrip("/") + "/"
    site = docs.parent
    base = urlsplit(urljoin(docs_url, "../"))
    guides = set(docs.rglob("index.html"))
    if docs / "index.html" not in guides:
        raise ValueError(f"Missing documentation home in {docs}")

    def check_link(source: str, href: str) -> Path | None:
        target = urlsplit(urljoin(source, href))
        if (target.scheme, target.netloc) != (base.scheme, base.netloc):
            return None
        if not target.path.startswith(base.path):
            raise ValueError(f"{source}: {href!r} leaves the Pages project path")
        path = (site / unquote(target.path[len(base.path) :])).resolve()
        if path == site and not with_studio:
            return None
        if path.is_dir():
            path = path / "index.html"
        if not path.is_relative_to(site) or not path.is_file():
            raise ValueError(f"{source}: {href!r} points to a missing page or asset")
        if (
            target.fragment
            and path.suffix == ".html"
            and unquote(target.fragment) not in read_page(path).ids
        ):
            raise ValueError(f"{source}: {href!r} points to a missing heading")
        return path

    pages = list(docs.rglob("*.html"))
    if with_studio:
        home = site / "index.html"
        if (
            "root" not in read_page(home).ids
            or (site / "404.html").read_bytes() != home.read_bytes()
        ):
            raise ValueError("Studio home or its Pages fallback is missing")
        for asset in ("dotnet.js", "ThreatModelForge.Wasm.wasm"):
            if not (site / "wasm" / "_framework" / asset).is_file():
                raise ValueError(f"Missing Studio runtime asset: {asset}")
        pages.append(home)

    for path in pages:
        url = urljoin(
            base.geturl(), path.relative_to(site).as_posix().removesuffix("index.html")
        )
        page = read_page(path)
        if path in guides and page.canonical != url:
            raise ValueError(
                f"{path}: expected canonical URL {url}, got {page.canonical}"
            )
        for link in page.links:
            check_link(url, link)

    entries: list[dict[str, str]] = json.loads(
        (docs / "search/search_index.json").read_text(encoding="utf-8")
    )["docs"]
    indexed = {check_link(docs_url, entry["location"]) for entry in entries}
    if indexed != guides:
        raise ValueError(
            f"Search index does not match the published guides: {indexed ^ guides}"
        )
    print(
        f"Verified {len(guides)} guides, rendered links and {len(entries)} search locations"
        + (", including the Studio demo and WASM runtime." if with_studio else ".")
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("docs_dir", type=Path)
    parser.add_argument(
        "--with-studio",
        action="store_true",
        help="also verify the adjacent Studio deployment",
    )
    parser.add_argument(
        "--docs-url",
        default=os.environ.get(
            "TMFORGE_DOCS_URL", "https://hacks4snacks.github.io/tmforge/docs/"
        ),
    )
    args = parser.parse_args()
    check_site(args.docs_dir.resolve(), args.docs_url, args.with_studio)
