from dataclasses import dataclass

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


DEFAULT_TIMEOUT = 30

# A server's Retry-After can outlast the worker's time limit.
MAX_RETRY_AFTER = 60


def parse_log_body(response, limit=4096):
    raw = response.content
    if not raw:
        return ""
    return raw[:limit].decode(response.encoding or "utf-8", "replace")


class CappedRetry(Retry):
    def get_retry_after(self, response):
        retry_after = super().get_retry_after(response)
        return None if retry_after is None else min(retry_after, MAX_RETRY_AFTER)


@dataclass
class HttpTransport:
    retry_max: int = 0
    retry_backoff_factor: float = 0.0

    def send(self, method, url, **kw):
        kw.setdefault("timeout", DEFAULT_TIMEOUT)
        try:
            with self._build_session() as session:
                return session.request(method, url, **kw)
        except requests.RequestException as err:
            raise ConnectionError(f"Could not connect to {url}: {err}") from err

    def _build_session(self):
        retry = CappedRetry(
            total=self.retry_max,
            backoff_factor=self.retry_backoff_factor,
            status_forcelist=(429, 500, 502, 503, 504),
            respect_retry_after_header=True,
            raise_on_status=False,
            # Default allowed_methods: POST is not retried.
        )
        session = requests.Session()
        adapter = HTTPAdapter(max_retries=retry)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        return session
