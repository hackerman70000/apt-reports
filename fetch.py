#!/usr/bin/env -S uv run

import json
import re
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from loguru import logger

from config import (
    ACTORS_LIST_URL,
    CDX_QUERY_DELAY,
    CHECKPOINT_FILE,
    DEFAULT_RATE_LIMIT,
    HEADERS,
    MALPEDIA_BASE_URL,
    MAX_PDF_SIZE,
    MAX_RETRIES,
    METADATA_FILE,
    MIN_PDF_SIZE,
    PAGE_TIMEOUT,
    PDF_MAGIC_BYTES,
    PRESCRAPE_METADATA,
    REQUEST_TIMEOUT,
    SCRAPE_DELAY,
    SHARED_DIR,
    WAYBACK_ARCHIVE_BASE,
    WAYBACK_CDX_API,
    WAYBACK_DOWNLOAD_DELAY,
)


@dataclass
class Reference:
    title: str
    url: str
    date: Optional[str] = None
    organization: Optional[str] = None


@dataclass
class ThreatActor:
    name: str
    malpedia_url: str
    aliases: List[str] = field(default_factory=list)
    description: Optional[str] = None
    attribution: Optional[str] = None
    malware_families: List[str] = field(default_factory=list)
    references: List[Reference] = field(default_factory=list)
    reference_count: int = 0


@dataclass
class WaybackSnapshot:
    timestamp: str
    url: str
    mimetype: str
    statuscode: str
    digest: str

    @property
    def archive_url(self) -> str:
        return f"{WAYBACK_ARCHIVE_BASE}/{self.timestamp}/{self.url}"

    @property
    def year(self) -> int:
        return int(self.timestamp[:4])


class UnifiedCheckpoint:
    def __init__(self, checkpoint_file: Path):
        self.checkpoint_file = checkpoint_file
        self.scraped_actors: Dict[str, dict] = {}
        self.downloaded: Dict[str, dict] = {}
        self.failed_direct: Dict[str, str] = {}
        self.recovered_wayback: Dict[str, dict] = {}
        self.failed_wayback: Dict[str, str] = {}
        self.load()

    def load(self):
        if self.checkpoint_file.exists():
            try:
                with open(self.checkpoint_file) as f:
                    data = json.load(f)
                    self.scraped_actors = data.get("scraped_actors", {})
                    self.downloaded = data.get("downloaded", {})
                    self.failed_direct = data.get("failed_direct", {})
                    self.recovered_wayback = data.get("recovered_wayback", {})
                    self.failed_wayback = data.get("failed_wayback", {})
                logger.info(
                    f"Loaded checkpoint: {len(self.scraped_actors)} actors, "
                    f"{len(self.downloaded)} downloaded, {len(self.recovered_wayback)} recovered"
                )
            except Exception as e:
                logger.warning(f"Failed to load checkpoint: {e}")

    def save(self):
        data = {
            "scraped_actors": self.scraped_actors,
            "downloaded": self.downloaded,
            "failed_direct": self.failed_direct,
            "recovered_wayback": self.recovered_wayback,
            "failed_wayback": self.failed_wayback,
            "updated_at": time.time(),
        }
        with open(self.checkpoint_file, "w") as f:
            json.dump(data, f, indent=2)


class RateLimiter:
    def __init__(self, default_delay: float = DEFAULT_RATE_LIMIT):
        self.default_delay = default_delay
        self.last_request = defaultdict(float)
        self.domain_delays = {
            "virustotal.com": 3.0,
            "google.com": 2.0,
            "githubusercontent.com": 1.0,
            "web.archive.org": WAYBACK_DOWNLOAD_DELAY,
        }

    def wait(self, url: str):
        domain = urlparse(url).netloc.lower().replace("www.", "")
        delay = self.domain_delays.get(domain, self.default_delay)

        elapsed = time.time() - self.last_request[domain]
        if elapsed < delay:
            wait_time = delay - elapsed
            time.sleep(wait_time)

        self.last_request[domain] = time.time()


class MalpediaScraper:
    def __init__(self, checkpoint: UnifiedCheckpoint):
        self.checkpoint = checkpoint
        self.session = requests.Session()
        self.session.headers.update(HEADERS)

    def get_page(self, url: str, retries: int = MAX_RETRIES) -> Optional[BeautifulSoup]:
        for attempt in range(retries):
            try:
                response = self.session.get(url, timeout=PAGE_TIMEOUT)
                response.raise_for_status()
                soup = BeautifulSoup(response.content, "html.parser")
                time.sleep(SCRAPE_DELAY)
                return soup
            except requests.Timeout:
                if attempt < retries - 1:
                    time.sleep(SCRAPE_DELAY * (attempt + 1))
                    continue
                logger.error(f"Timeout fetching {url}")
                return None
            except requests.RequestException as e:
                if attempt < retries - 1:
                    time.sleep(SCRAPE_DELAY * (attempt + 1))
                    continue
                logger.error(f"Failed to fetch {url}: {e}")
                return None
        return None

    def get_actor_list(self) -> List[Tuple[str, str]]:
        logger.info("Fetching actor list from Malpedia")
        soup = self.get_page(ACTORS_LIST_URL)

        if not soup:
            return []

        actors = []
        actor_rows = soup.find_all(
            "tr",
            class_="clickable-row",
            attrs={"data-href": re.compile(r"/actor/[a-z0-9_-]+")},
        )

        for row in actor_rows:
            actor_href = row.get("data-href", "")
            actor_url = urljoin(MALPEDIA_BASE_URL, actor_href)
            common_name_td = row.find("td", class_="common_name")
            actor_name = common_name_td.text.strip() if common_name_td else ""

            if actor_name and actor_url:
                actors.append((actor_name, actor_url))

        logger.info(f"Found {len(actors)} threat actors")
        return actors

    def scrape_actor_page(
        self, actor_name: str, actor_url: str
    ) -> Optional[ThreatActor]:
        logger.info(f"Scraping actor: {actor_name}")
        soup = self.get_page(actor_url)

        if not soup:
            return None

        actor = ThreatActor(name=actor_name, malpedia_url=actor_url)

        try:
            actor.aliases = self._extract_aliases(soup)
            actor.description = self._extract_description(soup)
            actor.attribution = self._extract_attribution(soup)
            actor.malware_families = self._extract_malware_families(soup)
            actor.references = self._extract_references(soup)
            actor.reference_count = len(actor.references)

            logger.info(f"Scraped {actor_name}: {actor.reference_count} references")
            return actor
        except Exception as e:
            logger.error(f"Error extracting data from {actor_name}: {e}")
            return None

    def _extract_aliases(self, soup: BeautifulSoup) -> List[str]:
        aliases = []
        aka_div = soup.find("div", string=re.compile(r"^\s*aka:\s*"))
        if aka_div:
            aka_text = aka_div.text.strip()
            if aka_text.startswith("aka:"):
                aka_text = aka_text[4:].strip()
                aliases = [
                    alias.strip() for alias in aka_text.split(",") if alias.strip()
                ]
        return aliases

    def _extract_description(self, soup: BeautifulSoup) -> Optional[str]:
        desc_section = soup.find("div", class_="card-body")
        if desc_section:
            paragraphs = desc_section.find_all("p")
            if paragraphs:
                return " ".join(p.text.strip() for p in paragraphs if p.text.strip())
        return None

    def _extract_attribution(self, soup: BeautifulSoup) -> Optional[str]:
        dt_tags = soup.find_all("dt", limit=50)
        for dt in dt_tags:
            if dt.text and "ttribution" in dt.text.lower():
                dd = dt.find_next_sibling("dd")
                if dd:
                    return dd.text.strip()
        return None

    def _extract_malware_families(self, soup: BeautifulSoup) -> List[str]:
        families = set()
        malware_links = soup.find_all("a", href=re.compile(r"/details/[a-z0-9._-]+"))
        for link in malware_links[:1000]:
            family_name = link.text.strip()
            if family_name:
                families.add(family_name)
        return list(families)

    def _extract_references(self, soup: BeautifulSoup) -> List[Reference]:
        references = []
        ref_rows = soup.find_all(
            "tr", class_="clickable-row-newtab", attrs={"data-href": True}
        )

        for row in ref_rows:
            try:
                url = row.get("data-href", "")
                if not url:
                    continue

                date_span = row.find("span", class_="date")
                date = date_span.text.strip() if date_span else None

                td = row.find("td", class_="content")
                if not td:
                    continue

                text_content = td.get_text(separator=" ", strip=True)
                title_parts = text_content.split("⋅")
                title = (
                    title_parts[-1].strip()
                    if len(title_parts) > 1
                    else text_content[:100]
                )

                org_match = re.search(r"⋅\s*([^⋅]+?)\s*⋅", text_content)
                organization = org_match.group(1).strip() if org_match else None

                references.append(
                    Reference(
                        title=title, url=url, date=date, organization=organization
                    )
                )
            except Exception as e:
                logger.debug(f"Error parsing reference: {e}")
                continue

        return references

    def scrape_all(
        self, max_actors: Optional[int] = None, skip_to: Optional[int] = None
    ) -> List[ThreatActor]:
        actor_list = self.get_actor_list()

        if skip_to:
            actor_list = actor_list[skip_to:]

        if max_actors:
            actor_list = actor_list[:max_actors]

        actors = []
        for actor_name, actor_url in actor_list:
            if actor_name in self.checkpoint.scraped_actors:
                logger.info(f"Skipping already scraped: {actor_name}")
                continue

            actor = self.scrape_actor_page(actor_name, actor_url)
            if actor:
                actors.append(actor)
                self.checkpoint.scraped_actors[actor_name] = asdict(actor)
                self.checkpoint.save()

        return actors


class PDFDownloader:
    def __init__(self, checkpoint: UnifiedCheckpoint, rate_limiter: RateLimiter):
        self.checkpoint = checkpoint
        self.rate_limiter = rate_limiter
        self.session = requests.Session()
        self.session.headers.update(HEADERS)

    def validate_pdf(self, file_path: Path) -> Tuple[bool, Optional[str]]:
        if not file_path.exists():
            return False, "File does not exist"

        file_size = file_path.stat().st_size

        if file_size < MIN_PDF_SIZE:
            return False, f"File too small ({file_size} bytes)"

        if file_size > MAX_PDF_SIZE:
            return False, f"File too large ({file_size} bytes)"

        try:
            with open(file_path, "rb") as f:
                header = f.read(4)
                if not header.startswith(PDF_MAGIC_BYTES):
                    return False, "Invalid PDF magic bytes"
        except Exception as e:
            return False, f"Read error: {e}"

        return True, None

    def download_pdf(self, url: str, output_path: Path) -> Tuple[bool, Optional[str]]:
        output_path.parent.mkdir(parents=True, exist_ok=True)

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                self.rate_limiter.wait(url)

                response = self.session.get(
                    url, timeout=REQUEST_TIMEOUT, allow_redirects=True, stream=True
                )
                response.raise_for_status()

                with open(output_path, "wb") as f:
                    for chunk in response.iter_content(chunk_size=8192):
                        if chunk:
                            f.write(chunk)

                is_valid, error = self.validate_pdf(output_path)

                if is_valid:
                    file_size = output_path.stat().st_size
                    logger.success(
                        f"Downloaded: {output_path.name} ({file_size:,} bytes)"
                    )
                    return True, None
                else:
                    output_path.unlink(missing_ok=True)
                    if attempt < MAX_RETRIES:
                        time.sleep(2**attempt)
                        continue
                    return False, f"Validation failed: {error}"

            except requests.exceptions.RequestException as e:
                if attempt < MAX_RETRIES:
                    time.sleep(2**attempt)
                    continue
                return False, str(e)
            except Exception as e:
                output_path.unlink(missing_ok=True)
                return False, str(e)

        return False, "Max retries exceeded"

    def extract_pdf_year(self, reference: Reference) -> int:
        if reference.date:
            year_match = re.search(r"(20\d{2})", reference.date)
            if year_match:
                return int(year_match.group(1))
        return 2020

    def download_all_pdfs(self, actors: List[ThreatActor]) -> Dict[str, int]:
        logger.info("Starting PDF downloads")

        stats = {"downloaded": 0, "skipped": 0, "failed": 0}

        for actor in actors:
            for ref in actor.references:
                if ".pdf" not in ref.url.lower():
                    continue

                if ref.url in self.checkpoint.downloaded:
                    stats["skipped"] += 1
                    continue

                year = self.extract_pdf_year(ref)
                filename = (
                    Path(urlparse(ref.url).path).name
                    or f"report_{abs(hash(ref.url)) % 100000000:08x}.pdf"
                )
                output_path = SHARED_DIR / str(year) / filename

                logger.info(f"Downloading: {filename}")
                success, error = self.download_pdf(ref.url, output_path)

                if success:
                    self.checkpoint.downloaded[ref.url] = {
                        "filename": filename,
                        "year": year,
                        "actors": [actor.name],
                    }
                    stats["downloaded"] += 1
                else:
                    self.checkpoint.failed_direct[ref.url] = error or "Unknown error"
                    stats["failed"] += 1

                self.checkpoint.save()

        return stats


class WaybackRecovery:
    def __init__(self, checkpoint: UnifiedCheckpoint, rate_limiter: RateLimiter):
        self.checkpoint = checkpoint
        self.rate_limiter = rate_limiter
        self.session = requests.Session()
        self.session.headers.update(HEADERS)
        self.pdf_downloader = PDFDownloader(checkpoint, rate_limiter)

    def should_try_wayback(self, error: str) -> bool:
        skip_patterns = [
            "Invalid PDF magic bytes",
            "Validation failed",
            "File too small",
        ]
        return not any(pattern in error for pattern in skip_patterns)

    def query_cdx(self, url: str) -> List[WaybackSnapshot]:
        logger.debug(f"Querying CDX for: {url[:60]}")

        params = {
            "url": url,
            "output": "json",
            "fl": "timestamp,original,mimetype,statuscode,digest",
            "from": "1996",
            "to": "2025",
            "filter": "statuscode:200",
            "collapse": "digest",
        }

        try:
            time.sleep(CDX_QUERY_DELAY)
            response = self.session.get(
                WAYBACK_CDX_API, params=params, timeout=REQUEST_TIMEOUT
            )
            response.raise_for_status()

            data = response.json()
            if not data or len(data) < 2:
                return []

            headers = data[0]
            snapshots = []

            for row in data[1:]:
                snapshot_data = dict(zip(headers, row))
                if ".pdf" in snapshot_data["original"].lower():
                    snapshots.append(
                        WaybackSnapshot(
                            timestamp=snapshot_data["timestamp"],
                            url=snapshot_data["original"],
                            mimetype=snapshot_data.get("mimetype", ""),
                            statuscode=snapshot_data.get("statuscode", ""),
                            digest=snapshot_data.get("digest", ""),
                        )
                    )

            logger.info(f"Found {len(snapshots)} snapshots")
            return snapshots

        except Exception as e:
            logger.warning(f"CDX query failed: {e}")
            return []

    def download_from_wayback(
        self, snapshot: WaybackSnapshot, output_path: Path
    ) -> bool:
        try:
            self.rate_limiter.wait(snapshot.archive_url)

            response = self.session.get(
                snapshot.archive_url,
                timeout=REQUEST_TIMEOUT,
                stream=True,
                allow_redirects=True,
            )

            if response.status_code == 404:
                return False

            response.raise_for_status()
            content = response.content

            if len(content) < MIN_PDF_SIZE or not content.startswith(PDF_MAGIC_BYTES):
                return False

            output_path.parent.mkdir(parents=True, exist_ok=True)
            with open(output_path, "wb") as f:
                f.write(content)

            logger.success(f"Recovered from Wayback: {output_path.name}")
            return True

        except Exception as e:
            logger.warning(f"Wayback download failed: {e}")
            return False

    def recover_failed_pdfs(self) -> Dict[str, int]:
        logger.info("Starting Wayback recovery")

        total_failed = len(self.checkpoint.failed_direct)
        skipped = []
        candidates = []

        for url, error in self.checkpoint.failed_direct.items():
            if url in self.checkpoint.recovered_wayback:
                continue
            if self.should_try_wayback(error):
                candidates.append((url, error))
            else:
                skipped.append((url, error))

        if skipped:
            logger.info(
                f"Skipping {len(skipped)} validation failures (not recoverable via Wayback)"
            )

        logger.info(f"Attempting recovery for {len(candidates)} failed PDFs")

        stats = {"recovered": 0, "no_archive": 0, "failed": 0}

        for url, error in candidates:
            logger.info(f"Recovering: {url[:60]}")

            snapshots = self.query_cdx(url)

            if not snapshots:
                stats["no_archive"] += 1
                continue

            year = snapshots[0].year
            filename = (
                Path(urlparse(url).path).name
                or f"report_{abs(hash(url)) % 100000000:08x}.pdf"
            )
            output_path = SHARED_DIR / str(year) / filename

            recovered = False
            for snapshot in snapshots:
                if self.download_from_wayback(snapshot, output_path):
                    self.checkpoint.recovered_wayback[url] = {
                        "filename": filename,
                        "year": year,
                        "timestamp": snapshot.timestamp,
                    }
                    self.checkpoint.save()
                    stats["recovered"] += 1
                    recovered = True
                    break

            if not recovered:
                self.checkpoint.failed_wayback[url] = "All snapshots failed"
                stats["failed"] += 1

            self.checkpoint.save()

        return stats


def print_statistics(checkpoint: UnifiedCheckpoint):
    logger.info(f"Actors scraped: {len(checkpoint.scraped_actors)}")
    logger.info(f"PDFs downloaded: {len(checkpoint.downloaded)}")
    logger.info(f"PDFs recovered: {len(checkpoint.recovered_wayback)}")
    logger.info(
        f"Total PDFs: {len(checkpoint.downloaded) + len(checkpoint.recovered_wayback)}"
    )
    logger.info(f"Failed downloads: {len(checkpoint.failed_direct)}")
    logger.info(f"Failed recovery: {len(checkpoint.failed_wayback)}")


import typer


def main(
    max_actors: Optional[int] = typer.Option(
        None, help="Maximum number of actors to scrape"
    ),
    skip_to: Optional[int] = typer.Option(None, help="Skip first N actors in the list"),
    skip_scraping: bool = typer.Option(False, help="Skip scraping, only download PDFs"),
    skip_download: bool = typer.Option(
        False, help="Skip direct downloads, only try Wayback"
    ),
    skip_wayback: bool = typer.Option(False, help="Skip Wayback recovery"),
):
    checkpoint = UnifiedCheckpoint(CHECKPOINT_FILE)
    rate_limiter = RateLimiter()

    actors = []
    if not skip_scraping:
        logger.info("Scraping Malpedia actors")
        scraper = MalpediaScraper(checkpoint)
        actors = scraper.scrape_all(max_actors=max_actors, skip_to=skip_to)

        actors_data = [asdict(actor) for actor in actors]
        with open(METADATA_FILE, "w") as f:
            json.dump(actors_data, f, indent=2)
        logger.success(f"Saved {len(actors)} actors to {METADATA_FILE}")

    if not skip_download:
        if not actors:
            metadata_source = (
                PRESCRAPE_METADATA if PRESCRAPE_METADATA.exists() else METADATA_FILE
            )

            logger.info(f"Loading metadata from {metadata_source.name}")
            with open(metadata_source) as f:
                actors_data = json.load(f)

            if skip_to:
                actors_data = actors_data[skip_to:]
            if max_actors:
                actors_data = actors_data[:max_actors]

            actors = [
                ThreatActor(
                    **{
                        **actor_dict,
                        "references": [
                            Reference(**ref) for ref in actor_dict.get("references", [])
                        ],
                    }
                )
                for actor_dict in actors_data
            ]
            logger.info(f"Loaded {len(actors)} actors")

        logger.info("Downloading PDFs")
        downloader = PDFDownloader(checkpoint, rate_limiter)
        download_stats = downloader.download_all_pdfs(actors)
        logger.info(
            f"Downloaded: {download_stats['downloaded']}, Failed: {download_stats['failed']}"
        )

    if not skip_wayback:
        logger.info("Starting Wayback recovery")
        recovery = WaybackRecovery(checkpoint, rate_limiter)
        recovery_stats = recovery.recover_failed_pdfs()
        logger.info(
            f"Recovered: {recovery_stats['recovered']}, No archive: {recovery_stats['no_archive']}"
        )

    print_statistics(checkpoint)
    logger.success("Pipeline complete")


if __name__ == "__main__":
    typer.run(main)
