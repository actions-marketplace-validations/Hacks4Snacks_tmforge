import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urljoin, urlsplit
from xml.etree.ElementTree import Element

from markdown.extensions import Extension
from markdown.treeprocessors import Treeprocessor
from mkdocs.structure.files import File

PUBLIC_STUDIO = "https://hacks4snacks.github.io/tmforge/"
STUDIO_ASSETS = {
    "assets/studio-theme.css": "src/ThreatModelForge.Studio/src/theme.css",
    "assets/tmforge.png": "src/ThreatModelForge.Vscode/media/icon.png",
}


def guide_paths(nav: list[Any]) -> Iterator[str]:
    for entry in nav:
        if isinstance(entry, str):
            yield entry
            continue
        for value in entry.values():
            if isinstance(value, list):
                yield from guide_paths(value)
            else:
                yield value


def heading_id(title: str, separator: str) -> str:
    return re.sub(r"[^\w -]", "", title.lower().strip()).replace(" ", separator)


class RepositoryLinks(Treeprocessor):
    def __init__(
        self, source: Path, docs: Path, repo_url: str, studio_url: str
    ) -> None:
        super().__init__()
        self.source = source
        self.docs = docs
        self.repo = docs.parent
        self.repo_url = repo_url.rstrip("/")
        self.studio_url = studio_url

    def run(self, root: Element) -> None:
        for heading in root.iter():
            anchor = heading.get("id", "")
            if heading.tag in {"h2", "h3"} and anchor[:1].isdigit():
                heading.append(
                    Element(
                        "span",
                        {
                            "id": f"section-{anchor}",
                            "class": "outline-target",
                            "aria-hidden": "true",
                        },
                    )
                )
        for link in root.iter("a"):
            href = link.get("href", "")
            if href == PUBLIC_STUDIO:
                link.set("href", self.studio_url)
                continue
            parts = urlsplit(href)
            if (
                parts.scheme
                or parts.netloc
                or not parts.path
                or parts.path.startswith("/")
            ):
                continue
            target = (self.source.parent / unquote(parts.path)).resolve()
            if target.is_relative_to(self.docs):
                continue
            if not target.is_relative_to(self.repo) or not target.exists():
                raise ValueError(
                    f"{self.source.name}: invalid repository link {href!r}"
                )
            kind = "tree" if target.is_dir() else "blob"
            path = quote(target.relative_to(self.repo).as_posix())
            url = urlsplit(f"{self.repo_url}/{kind}/main/{path}")
            link.set(
                "href",
                url._replace(query=parts.query, fragment=parts.fragment).geturl(),
            )


class GuideMarkdown(Extension):
    links: RepositoryLinks
    studio_url: str

    def extendMarkdown(self, md: Any) -> None:
        md.treeprocessors.register(self.links, "tmforge_repository_links", 1)


extension = GuideMarkdown()


def on_config(config: Any) -> None:
    docs_url = os.environ.get("TMFORGE_DOCS_URL")
    if docs_url:
        config.site_url = docs_url.rstrip("/") + "/"
    config.repo_url = os.environ.get("TMFORGE_REPO_URL", config.repo_url)
    extension.studio_url = (
        urljoin(config.site_url, "../") if docs_url else PUBLIC_STUDIO
    )
    studio_link = {"Open Studio": extension.studio_url}
    if studio_link not in config.nav:
        config.nav.append(studio_link)
    config.mdx_configs.setdefault("toc", {})["slugify"] = heading_id
    if extension not in config.markdown_extensions:
        config.markdown_extensions.append(extension)


def on_pre_page(page: Any, config: Any, files: Any) -> None:
    docs = Path(config.docs_dir)
    extension.links = RepositoryLinks(
        docs / page.file.src_uri, docs, config.repo_url, extension.studio_url
    )


def on_files(files: Any, config: Any) -> None:
    guides = set(guide_paths(config.nav))
    for file in list(files):
        if file.src_dir == config.docs_dir and file.src_uri not in guides:
            files.remove(file)
    repo = Path(config.docs_dir).parent
    for destination, source in STUDIO_ASSETS.items():
        files.append(
            File.generated(config, destination, abs_src_path=str(repo / source))
        )
