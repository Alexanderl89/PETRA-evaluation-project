"""A local stand-in for the llama.cpp router, used by the offline tests.

It binds to 127.0.0.1 on a free port and answers the model list, /props and chat
completions with schema-valid replies, so the real client, graph and logging
code all run with no real model and no external network.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from src.agents.prompts import NessusAnalysSysPrompts as Prompts
from src.ranking import TOP_N, priority_system_prompt


def _triage_item(item: dict) -> dict:
    return {"id": item["id"], "title": f"title {item['id']}", "summary": "summary",
            "severity": "high", "justification": "justification"}


def build_reply(messages: list[dict]) -> str:
    """A valid JSON reply for whichever pipeline stage the system prompt names."""
    system = next((m["content"] for m in messages if m["role"] == "system"), "")
    human = next((m["content"] for m in messages if m["role"] == "user"), "{}")
    if system == Prompts.STRIP.value:
        return "condensed"  # strip replies in plain text
    try:
        data = json.loads(human)
    except ValueError:
        return "plain reply"
    if system in (Prompts.TRIAGE.value, Prompts.TRIAGE_PART.value):
        return json.dumps({"items": [_triage_item(i) for i in data["items"]]})
    if system == Prompts.ENRICH.value:
        return json.dumps({"items": [_triage_item(i) for i in data["to_enrich"]["items"]]})
    if system == priority_system_prompt(TOP_N):
        return json.dumps({"items": [{"id": i["id"]} for i in data["items"]][:TOP_N]})
    return "plain reply"


class FakeRouter:
    def __init__(self, model_ids):
        self.model_ids = list(model_ids)
        self.failing_models: set[str] = set()  # load fine, but every stage request fails
        self.unloadable_models: set[str] = set()  # every request, the start check included, fails to load
        self.start_checks: list[dict] = []  # the one-token model-start requests; kept out of `completions`
        self.fail_next = 0  # answer this many completions with a server error, then recover
        self.fail_calls: set[int] = set()  # completion numbers (1 = first) answered with a server error
        self.drop_next = 0  # close the connection on this many stage requests without answering (a tunnel drop)
        self.drop_checks = 0  # the same for this many model-start checks
        self.down_after_drop = 0  # after each drop, the model list refuses this many times (server still gone)
        self.dropped: list[dict] = []  # the requests whose connection was dropped; kept out of `completions`
        self._down = 0
        self.message_fields: dict = {"reasoning_content": "fake reasoning"}
        self.content_prefix = ""
        self.preset_note = ""
        self.launch_args: list[str] = ["--port", "1"]
        self.scripted_messages: list[dict] = []  # returned first, one per completion
        self.gets: list[str] = []
        self.completions: list[dict] = []
        self._lock = threading.Lock()
        router = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, code: int, body: dict) -> None:
                encoded = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def do_GET(self):
                with router._lock:
                    router.gets.append(self.path)
                if self.path == "/v1/models" and router._down > 0:
                    with router._lock:
                        router._down -= 1
                    self._send(503, {"error": {"message": "Loading"}})
                elif self.path == "/v1/models":
                    self._send(200, {"data": [{"id": m, "status": {"value": "unloaded", "args": router.launch_args,
                                                                   "preset": f"[{m}]{router.preset_note}"}}
                                              for m in router.model_ids]})
                elif self.path == "/props":
                    self._send(200, {"role": "router", "build_info": "test"})
                else:
                    self._send(404, {})

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(length))
                model = payload["model"]
                is_start_check = payload.get("max_tokens") == 1
                with router._lock:
                    counter = "drop_checks" if is_start_check else "drop_next"
                    drop = getattr(router, counter) > 0
                    if drop:
                        setattr(router, counter, getattr(router, counter) - 1)
                        router._down = router.down_after_drop
                        router.dropped.append(payload)
                if drop:
                    self.close_connection = True  # no response at all: the client sees a broken connection
                    return
                with router._lock:
                    (router.start_checks if is_start_check else router.completions).append(payload)
                if model in router.unloadable_models:
                    self._send(500, {"error": {"code": 500, "message": f"model name={model} failed to load",
                                               "type": "server_error"}})
                    return
                if is_start_check:
                    self._send(200, {"id": "chatcmpl-check", "object": "chat.completion", "created": 1,
                                     "model": model, "choices": [{"index": 0, "finish_reason": "length",
                                                                  "message": {"role": "assistant", "content": "p"}}]})
                    return
                with router._lock:
                    lost = router.fail_next > 0 or len(router.completions) in router.fail_calls
                    router.fail_next -= router.fail_next > 0
                if lost:
                    self._send(503, {"error": {"message": "connection to the model was lost"}})
                    return
                if model in router.failing_models:
                    self._send(400, {"error": {"message": f"[/x] failure for {model}"}})
                    return
                with router._lock:
                    scripted = router.scripted_messages.pop(0) if router.scripted_messages else None
                message = scripted or {"role": "assistant",
                                       "content": router.content_prefix + build_reply(payload["messages"]),
                                       **router.message_fields}
                self._send(200, {
                    "id": "chatcmpl-test", "object": "chat.completion", "created": 1, "model": model,
                    "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
                })

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.base_url = f"http://127.0.0.1:{self._server.server_port}/v1"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> "FakeRouter":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def requests_for(self, model: str) -> list[dict]:
        return [r for r in self.completions if r["model"] == model]
