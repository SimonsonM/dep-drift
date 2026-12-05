"""Store HTTP responses for six hours."""

import hashlib
import json
import os
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class FetchError(Exception):
    pass


class Client:
    def __init__(self, directory=None, offline=False, no_cache=False):
        root = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
        self.directory = Path(directory) if directory else root / "dep-drift"
        self.offline = offline
        self.no_cache = no_cache

    def json(self, url, payload=None):
        body = json.dumps(payload, sort_keys=True).encode() if payload is not None else None
        digest = hashlib.sha256(url.encode() + (body or b"")).hexdigest()
        path = self.directory / f"{digest}.json"
        if (not self.no_cache and path.exists()
                and (self.offline or time.time() - path.stat().st_mtime < 6 * 3600)):
            return json.loads(path.read_text())
        if self.offline:
            raise FetchError(f"No cached response for {url}. Run without --offline first.")
        request = Request(url, data=body, headers={"User-Agent": "dep-drift/0.1",
                                               "Content-Type": "application/json"})
        try:
            with urlopen(request, timeout=20) as response:
                result = json.load(response)
        except (HTTPError, URLError, TimeoutError, ValueError) as error:
            raise FetchError(f"Could not fetch {url}: {error}") from error
        if not self.no_cache:
            self.directory.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(result))
        return result
