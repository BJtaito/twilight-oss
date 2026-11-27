from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from html.parser import HTMLParser
import time
from urllib.parse import urljoin, urlsplit
from collections.abc import Callable

from twilight.control import checkpoint

from twilight.web.client import WebClient, WebFetchError, WebHop
from twilight.web.surface import SurfaceMapBuilder
from twilight.web.target import WebScopeError, normalize_url


@dataclass(frozen=True, slots=True)
class CrawlStats:
    pages_requested: int
    endpoints_discovered: int
    external_links_skipped: int
    failed_requests: int


class SiteCrawler:
    """Bounded, unauthenticated and same-origin GET crawler."""

    def __init__(
        self,
        client: WebClient | None = None,
        *,
        request_delay_seconds: float = 0.2,
    ) -> None:
        if not 0 <= request_delay_seconds <= 2:
            raise ValueError("request_delay_seconds must be from 0 to 2")
        self.client = client or WebClient()
        self.request_delay_seconds = request_delay_seconds

    def crawl(
        self,
        root_url: str,
        builder: SurfaceMapBuilder,
        *,
        approve_network: bool = False,
        allow_private: bool = False,
        max_pages: int = 25,
        max_depth: int = 2,
        max_redirects: int = 3,
        cancelled: Callable[[], bool] | None = None,
        paused: Callable[[], None] | None = None,
    ) -> CrawlStats:
        if not approve_network:
            raise PermissionError(
                "Site mapping은 여러 HTTP GET 요청을 보냅니다. "
                "승인한다면 --approve-network를 명시하세요."
            )
        if not 1 <= max_pages <= 100:
            raise ValueError("crawl max_pages must be from 1 to 100")
        if not 0 <= max_depth <= 5:
            raise ValueError("crawl max_depth must be from 0 to 5")
        builder.mark_crawled()

        root = normalize_url(root_url)
        queue = deque([(root, 0, builder.root_id, "entry")])
        queued = {root}
        visited: set[str] = set()
        discovered_nodes: set[str] = {builder.root_id}
        failed = 0
        external = 0

        while queue and len(visited) < max_pages:
            checkpoint(paused, cancelled)
            url, depth, source_id, relation = queue.popleft()
            if url in visited:
                continue
            visited.add(url)
            if len(visited) > 1 and self.request_delay_seconds:
                time.sleep(self.request_delay_seconds)
            checkpoint(paused, cancelled)
            try:
                fetched = self.client.fetch(
                    url,
                    allow_private=allow_private,
                    max_redirects=max_redirects,
                )
            except (OSError, ValueError, WebFetchError, WebScopeError):
                failed += 1
                continue

            previous_id = source_id
            final_id = None
            for index, hop in enumerate(fetched.hops):
                hop_depth = depth
                content_type = hop.header("content-type")
                node_id = builder.add_endpoint(
                    hop.url,
                    kind="page" if _is_html(hop) else "resource",
                    method="GET",
                    status=hop.status,
                    observed=True,
                    depth=hop_depth,
                    content_type=content_type,
                    discovered_by="bounded-crawler",
                )
                discovered_nodes.add(node_id)
                if previous_id is not None:
                    builder.add_relation(
                        previous_id,
                        node_id,
                        "redirect" if index > 0 else relation,
                    )
                previous_id = node_id
                final_id = node_id

            if final_id is None or not _is_html(fetched.final_hop):
                continue
            if depth >= max_depth:
                continue

            parser = _SurfaceHTMLParser()
            try:
                parser.feed(_decode_html(fetched.final_hop))
            except (UnicodeError, ValueError):
                continue

            for candidate, candidate_relation, method, should_visit in parser.candidates:
                absolute = _candidate_url(fetched.final_url, candidate)
                if absolute is None:
                    continue
                if not _same_origin(root, absolute):
                    external += 1
                    continue
                child_id = builder.add_endpoint(
                    absolute,
                    kind="endpoint" if candidate_relation == "form-submit" else "page",
                    method=method,
                    observed=False,
                    depth=depth + 1,
                    discovered_by="bounded-crawler",
                )
                discovered_nodes.add(child_id)
                builder.add_relation(final_id, child_id, candidate_relation)
                if should_visit and method == "GET" and absolute not in queued:
                    queued.add(absolute)
                    queue.append((absolute, depth + 1, final_id, candidate_relation))

        return CrawlStats(
            pages_requested=len(visited),
            endpoints_discovered=len(discovered_nodes),
            external_links_skipped=external,
            failed_requests=failed,
        )


class _SurfaceHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.candidates: list[tuple[str, str, str, bool]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): value for key, value in attrs if value is not None}
        tag_value = tag.lower()
        if tag_value in {"a", "area"} and values.get("href"):
            self.candidates.append((values["href"], "link", "GET", True))
        elif tag_value in {"iframe", "frame"} and values.get("src"):
            self.candidates.append((values["src"], "embedded", "GET", True))
        elif tag_value == "script" and values.get("src"):
            self.candidates.append((values["src"], "script", "GET", False))
        elif tag_value == "form":
            action = values.get("action")
            if action:
                method = (values.get("method") or "GET").upper()
                if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                    method = "OTHER"
                self.candidates.append((action, "form-submit", method, False))


def _decode_html(hop: WebHop) -> str:
    content_type = hop.header("content-type") or ""
    charset = "utf-8"
    for part in content_type.split(";")[1:]:
        key, separator, value = part.strip().partition("=")
        if separator and key.lower() == "charset" and value.strip():
            charset = value.strip().strip('"\'')
            break
    try:
        return hop.body.decode(charset, errors="replace")
    except LookupError:
        return hop.body.decode("utf-8", errors="replace")


def _is_html(hop: WebHop) -> bool:
    content_type = (hop.header("content-type") or "").lower()
    return "text/html" in content_type or "application/xhtml+xml" in content_type


def _candidate_url(base: str, value: str) -> str | None:
    candidate = value.strip()
    if not candidate or candidate.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
        return None
    try:
        absolute = normalize_url(urljoin(base, candidate))
    except (ValueError, WebScopeError):
        return None
    return absolute


def _same_origin(left: str, right: str) -> bool:
    a = urlsplit(left)
    b = urlsplit(right)
    return (a.scheme, a.hostname, a.port or _default_port(a.scheme)) == (
        b.scheme,
        b.hostname,
        b.port or _default_port(b.scheme),
    )


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80
