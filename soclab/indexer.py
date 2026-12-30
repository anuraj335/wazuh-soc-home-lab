"""Read-only Wazuh indexer search. Credentials are supplied via environment."""
import base64
import json
import os
import re
import ssl
import urllib.parse
import urllib.request

from .core import normalize


def fetch_alerts(limit=200):
    """Fetch a bounded batch of findings."""
    return _search(limit)


def fetch_system_events(limit=200, auth_only=False):
    """Read normalized system events, optionally restricted to auth outcomes."""
    query = {"terms": {"event.action": ["authentication-failure", "logged-in"]}} if auth_only else {"match_all": {}}
    return _search(limit, index="wazuh-events-v5-system-activity", query=query)


def _search(limit, index=None, query=None):
    url = os.environ["WAZUH_INDEXER_URL"].rstrip("/")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path:
        raise ValueError("Indexer URL must be an HTTPS origin without credentials")
    index = index or os.environ.get("WAZUH_INDEX", "wazuh-findings-v5-*")
    if not re.fullmatch(r"[a-zA-Z0-9_.*-]+", index) or index.startswith(("-", "*", "_")):
        raise ValueError("Invalid index pattern")
    user = os.environ["WAZUH_INDEXER_USER"]
    password = os.environ["WAZUH_INDEXER_PASSWORD"]
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    body = json.dumps({"size": max(1, min(int(limit), 1000)), "sort": [{"@timestamp": "desc"}],
                       "query": query or {"match_all": {}}}).encode()
    req = urllib.request.Request(f"{url}/{index}/_search", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": "Basic " + token})
    context = ssl.create_default_context(cafile=os.environ.get("WAZUH_CA_FILE"))
    # Refuse redirects so credentials cannot be forwarded to another origin.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
    with opener.open(req, timeout=20) as response:
        raw = response.read(20_000_001)
    if len(raw) > 20_000_000:
        raise ValueError("Search response exceeds size limit")
    data = json.loads(raw)
    return [normalize(hit) for hit in data.get("hits", {}).get("hits", [])]
