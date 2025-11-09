from pathlib import Path

PROJECT_ROOT = Path(__file__).parent
DATA_DIR = PROJECT_ROOT / "data" / "malpedia"
REPORTS_DIR = DATA_DIR / "reports"
SHARED_DIR = REPORTS_DIR / "shared"

DATA_DIR.mkdir(parents=True, exist_ok=True)
SHARED_DIR.mkdir(parents=True, exist_ok=True)

MALPEDIA_BASE_URL = "https://malpedia.caad.fkie.fraunhofer.de"
ACTORS_LIST_URL = f"{MALPEDIA_BASE_URL}/actors"
WAYBACK_CDX_API = "http://web.archive.org/cdx/search/cdx"
WAYBACK_ARCHIVE_BASE = "https://web.archive.org/web"

METADATA_FILE = DATA_DIR / "actors_metadata.json"
CHECKPOINT_FILE = DATA_DIR / "fetch_checkpoint.json"
PRESCRAPE_METADATA = PROJECT_ROOT / "data" / "apt-reports.json"

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
}

PDF_MAGIC_BYTES = b"%PDF"
MIN_PDF_SIZE = 1024
MAX_PDF_SIZE = 500 * 1024 * 1024

SCRAPE_DELAY = 2.0
DEFAULT_RATE_LIMIT = 2.0
CDX_QUERY_DELAY = 3.0
WAYBACK_DOWNLOAD_DELAY = 4.0
REQUEST_TIMEOUT = 120
MAX_RETRIES = 3
PAGE_TIMEOUT = 120
