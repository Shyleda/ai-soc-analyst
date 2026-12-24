"""A minimal client for Ollama's local chat API, using the standard library."""
import json
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener


class LLMError(RuntimeError):
    """The model could not be reached or did not answer."""


class OllamaClient:
    def __init__(self, base_url: str, model: str, timeout: int) -> None:
        self.url = base_url.rstrip("/") + "/api/chat"
        self.model = model
        self.timeout = timeout
        self._opener = build_opener(ProxyHandler({}))  # never send logs via a proxy

    def chat(self, system: str, user: str, schema: dict) -> str:
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "format": schema,
            "stream": False,
            "options": {"temperature": 0, "num_ctx": 8192},
        }
        request = Request(self.url, json.dumps(payload).encode(),
                          {"Content-Type": "application/json"})
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                return json.load(response)["message"]["content"]
        except (URLError, OSError, ValueError, KeyError, TypeError) as exc:
            raise LLMError(f"Ollama request failed: {exc}") from exc
