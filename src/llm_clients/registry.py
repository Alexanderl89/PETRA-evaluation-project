"""Hand out chat clients for the models the configured server lists, defaulting to the current model."""
from __future__ import annotations
import json
import logging
import os
import re
from functools import partial
from pathlib import Path
from typing import ClassVar, Dict, Optional

import httpx
from dotenv import load_dotenv
from pydantic import SecretStr
from langchain_deepseek import ChatDeepSeek

from src.redaction import register_secret
from .reconnect import with_reconnect
from .call_trace import TraceCallback

load_dotenv()

logger = logging.getLogger("APP")
runlog = logging.getLogger("RUNLOG")  # active log file; warnings also reach the console

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / "model_config.json"
# Used only when the server does not report its context (ctx-size / parallel).
FALLBACK_CONTEXT_TOKENS = 65_536
# Local models can take well over the OpenAI SDK's 600 s default on a large
# prompt. No SDK retries: only a dropped connection is sent again, by
# with_reconnect after the server answers; any other failure fails the target.
REQUEST_TIMEOUT_S = 3600
_LEADING_THINK_RE = re.compile(r"^\s*<think(?:ing)?>(.*?)</think(?:ing)?>\s*", re.DOTALL | re.IGNORECASE)


class ModelLoadError(RuntimeError):
    """The server could not load or answer with the model, so nothing can run on it."""


class TracedChatDeepSeek(ChatDeepSeek):
    """Chat client for the llama.cpp server: server-side sampling, reasoning kept apart, dropped connections ridden out."""

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        """Send one chat request, sending it again after a dropped connection once the server is back."""
        send = partial(super()._agenerate, messages, stop=stop, run_manager=run_manager, **kwargs)
        headers = {"Authorization": f"Bearer {self.api_key.get_secret_value()}"} if self.api_key else {}
        return await with_reconnect(send, self.api_base, headers)

    @property
    def _default_params(self) -> dict:
        """The parent's request parameters without temperature, so the server's sampling settings apply."""
        params = super()._default_params
        params.pop("temperature", None)  # only ever set by the parent's o1-name validator
        return params

    def _create_chat_result(self, response, generation_info=None):
        """The parent's result plus extra response fields, with inline <think> reasoning moved out of the content."""
        result = super()._create_chat_result(response, generation_info)
        generation = result.generations[0]
        message = generation.message
        choices = getattr(response, "choices", None)
        extra = getattr(choices[0].message, "model_extra", None) if choices else None
        if extra:
            message.response_metadata["message_extra"] = extra

        # Reasoning sent inline would break JSON parsing, so keep only the answer as content.
        if isinstance(message.content, str) and (match := _LEADING_THINK_RE.match(message.content)):
            if "reasoning_content" not in message.additional_kwargs:
                message.additional_kwargs["reasoning_content"] = match.group(1).strip()
                message.response_metadata["inline_reasoning"] = True
            message.content = message.content[match.end():]
            generation.text = message.content
        return result


class ModelRegistry:
    """One per process: the configured server, the models it lists and the current default model."""
    _instance: ClassVar[Optional["ModelRegistry"]] = None

    def __new__(cls, *args, **kwargs):
        """Return the single shared instance, creating it the first time."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self, config_path: Optional[Path] = None):
        """Read the model config and the server's model list once; later calls do nothing."""
        if getattr(self, "_initialized", False):
            return

        path = Path(config_path or os.getenv("MODEL_CONFIG_PATH", DEFAULT_CONFIG_PATH))
        if not path.exists():
            logger.warning(f"Model config not found at {path}")
            exit("Exit: Could not load the model config")
        config = json.loads(path.read_text(encoding="utf-8"))
        if not config.get("base_url"):
            exit(f"Exit: No base_url in the model config at {path}")

        self.base_url: str = config["base_url"]
        self.api_key_env: Optional[str] = config.get("api_key_env")
        if self.api_key_env:
            register_secret(os.getenv(self.api_key_env))
        self._clients: Dict[str, ChatDeepSeek] = {}
        self.models: Dict[str, dict] = self._fetch_models()
        self.default_model: Optional[str] = self._pick_default(config.get("default_model"))
        self._initialized = True

    def _api_key(self) -> str:
        """The API key from the configured environment variable, or a dummy key."""
        return os.getenv(self.api_key_env, "dummyKey") if self.api_key_env else "dummyKey"

    def _fetch_models(self) -> Dict[str, dict]:
        """The models the server lists, by id; empty when the list can't be read."""
        headers = {"Authorization": f"Bearer {self._api_key()}"} if self.api_key_env else {}
        try:
            response = httpx.get(f"{self.base_url.rstrip('/')}/models", headers=headers, timeout=10.0)
            response.raise_for_status()
            return {m["id"]: m for m in response.json()["data"]}
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            logger.warning(f"Could not read the model list from {self.base_url}: {type(exc).__name__}",
                           extra={"markup": False})
            return {}

    def _pick_default(self, configured: Optional[str]) -> Optional[str]:
        """The configured default model, or the server's first model when that one isn't listed."""
        if not self.models or configured in self.models:
            return configured
        first = next(iter(self.models))
        logger.warning(f"Default model '{configured}' not found on the server, using '{first}'.",
                       extra={"markup": False})
        return first

    def set_default(self, name: str) -> None:
        """Make `name` the model used by every call that doesn't ask for a specific one."""
        if name not in self.models:
            raise ValueError(f"Model '{name}' is not available on {self.base_url}.")
        self.default_model = name

    def server_limits(self, name: str) -> tuple[Optional[int], Optional[int]]:
        """(tokens per request, parallel slots) from the model's launch arguments, None where not reported."""
        args = [str(a) for a in ((self.models.get(name) or {}).get("status") or {}).get("args") or []]

        def value(*flags: str) -> Optional[int]:
            """The positive integer after the first of `flags` in the launch arguments."""
            for flag in flags:
                if flag in args and args.index(flag) + 1 < len(args):
                    raw = args[args.index(flag) + 1]
                    if raw.isdigit() and int(raw) > 0:
                        return int(raw)
            return None

        ctx, slots = value("--ctx-size", "-c"), value("--parallel", "-np")
        if ctx is None or slots is None:
            return None, slots
        shared = "--kv-unified" in args or "-kvu" in args
        return (ctx if shared else ctx // slots), slots

    def context_per_request(self, name: str) -> int:
        """Tokens one request to `name` may use: what the server reports, or the fallback."""
        return self.server_limits(name)[0] or FALLBACK_CONTEXT_TOKENS

    def parallel_slots(self, name: str = "") -> int:
        """Requests the server runs at once for `name` (default model): --parallel, else 1."""
        return self.server_limits(name or self.default_model or "")[1] or 1

    async def check_loads(self, name: str) -> None:
        """Check `name` loads with a one-token request; ModelLoadError if it doesn't, ServerUnreachableError if the server is gone."""
        headers = {"Authorization": f"Bearer {self._api_key()}"} if self.api_key_env else {}
        body = {"model": name, "max_tokens": 1, "messages": [{"role": "user", "content": "ping"}]}

        async def send() -> httpx.Response:
            """Post the one-token request."""
            async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT_S) as http:
                return await http.post(f"{self.base_url.rstrip('/')}/chat/completions", json=body, headers=headers)

        try:
            response = await with_reconnect(send, self.base_url, headers)
        except httpx.HTTPError as exc:
            raise ModelLoadError(f"{type(exc).__name__}: {exc}") from exc
        if response.is_success:
            return
        try:
            message = response.json()["error"]["message"]
        except (ValueError, KeyError, TypeError):
            message = response.text[:200]
        raise ModelLoadError(f"HTTP {response.status_code}: {message}")

    def client(self, model: str = "", endpoint: str = "") -> ChatDeepSeek:
        """The cached chat client for `model` (default model if empty or not listed), created on first use."""
        base_url = endpoint or self.base_url
        if model and base_url == self.base_url and self.models and model not in self.models:
            runlog.warning(f"Model '{model}' not found, running default '{self.default_model}' instead.",
                                 extra={"markup": False})
            model = ""

        model_name = model or self.default_model
        if not model_name:
            raise RuntimeError("No model given and no default_model available.")

        cache_key = f"{base_url}|{model_name}"
        if cache_key not in self._clients:
            logger.debug(f"Creating LLM client: model={model_name} base_url={base_url}")
            self._clients[cache_key] = TracedChatDeepSeek(
                model=model_name,
                api_key=SecretStr(self._api_key()),
                base_url=base_url,
                timeout=REQUEST_TIMEOUT_S,
                max_retries=0,
                callbacks=[TraceCallback()],
            )
        return self._clients[cache_key]


def resolve_llm_api(model: str = "", endpoint: str = "") -> ChatDeepSeek:
    """The chat client for `model`, or for the default model."""
    return ModelRegistry().client(model, endpoint)


def context_share(share: float) -> int:
    """A share of the tokens one request to the current model may use."""
    registry = ModelRegistry()
    return int(registry.context_per_request(registry.default_model or "") * share)
