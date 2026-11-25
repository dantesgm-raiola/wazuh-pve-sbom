"""HTTP session shared by the feed clients."""
import requests

from int_sources import __version__

# What every feed call raises on a network or HTTP error.
FeedError = requests.RequestException


def session(product: str | None = None) -> requests.Session:
    """A session whose User-Agent names the calling tool too, e.g. "pve-sbom/0.1.0 int-sources/0.1.0".
    Feed operators (NVD, OSV) ask automated clients to identify themselves."""
    s = requests.Session()
    agent = f"int-sources/{__version__}"
    s.headers["User-Agent"] = f"{product} {agent}" if product else agent
    return s
