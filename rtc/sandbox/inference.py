"""Node-local inference backend — ADR-007.

Executes `ollama_inference` workloads by issuing an HTTP request to a
**node-configured, node-owned** model server (OpenAI-compatible `/v1/chat/completions`
or Ollama `/api/chat`). The endpoint URL and model resolution are a NODE-LOCAL
configuration decision — the workload/coordinator may name a model *identifier*,
but never the URL. This keeps prompt egress inside the node operator's trust domain
(ADR-004/005/006 authority boundary).

FAIL-CLOSED: if no backend is configured, the backend is unreachable, or the
requested model is not served locally, run() returns `failed` — it NEVER redirects
the prompt to an external endpoint, substitutes a different model silently, or
downgrades to the subprocess dev path.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
import urllib.error
import urllib.request
import pathlib
from typing import Any

from .subprocess import Sandbox, SandboxResult


# Node config shape (in WorkloadRunner.config["inference"]):
#   api_style: "openai" | "ollama"
#   base_url:  "http://localhost:8080"   (node-owned; never workload-controlled)
#   default_model: "ornith.gguf"
#   allowed_models: ["ornith.gguf"]      (node-owned allow-list; fail-closed if unset model)


class InferenceSandbox(Sandbox):
    """Node-local model inference backend behind the Sandbox trait (kind='inference')."""

    kind = "inference"

    def __init__(self, config: dict | None = None):
        self.config = config or {}
        self.inference_cfg = self.config.get("inference") or {}
        self.runtime_bin = None  # not a CLI; HTTP backend
        # available = node has a backend configured; reachability checked at run()
        self._configured = bool(self.inference_cfg.get("base_url"))

    @property
    def available(self) -> bool:
        """True only when the node has a locally-configured inference backend."""
        return self._configured

    # ------------------------------------------------------------------ #
    # Endpoint + model resolution (NODE-LOCAL only)
    # ------------------------------------------------------------------ #
    def _resolve_endpoint(self) -> tuple[str, str]:
        """Return (http_url, api_style). Raises RuntimeError if node has no backend."""
        if not self._configured:
            raise RuntimeError("inference_backend_unavailable")
        api_style = self.inference_cfg.get("api_style", "openai")
        base = self.inference_cfg["base_url"].rstrip("/")
        path = "/v1/chat/completions" if api_style == "openai" else "/api/chat"
        return f"{base}{path}", api_style

    def _resolve_model(self, workload: dict) -> str:
        """Resolve which local model serves this workload (node-owned allow-list)."""
        req = workload.get("requirements", {})
        requested = req.get("model")
        default = self.inference_cfg.get("default_model")
        allowed = self.inference_cfg.get("allowed_models")
        if requested:
            if allowed and requested not in allowed:
                raise RuntimeError("model_unavailable")
            return requested
        if default:
            return default
        raise RuntimeError("model_unavailable")

    @staticmethod
    def _prompt_of(workload: dict) -> str:
        artifact = workload.get("artifact", {})
        if artifact.get("kind") == "inline" and artifact.get("inline_b64"):
            return base64.b64decode(artifact["inline_b64"]).decode("utf-8")
        # Fall back to first inline input if present
        for inp in workload.get("inputs", []):
            if inp.get("inline_b64"):
                return base64.b64decode(inp["inline_b64"]).decode("utf-8")
        raise RuntimeError("no prompt in workload artifact")

    # ------------------------------------------------------------------ #
    # Request building
    # ------------------------------------------------------------------ #
    def _build_payload(self, prompt: str, model: str, api_style: str) -> dict:
        messages = [{"role": "user", "content": prompt}]
        if api_style == "openai":
            return {
                "model": model,
                "messages": messages,
                "temperature": 0,
                "seed": 0,
                "stream": False,
            }
        # Ollama /api/chat
        return {
            "model": model,
            "messages": messages,
            "temperature": 0,
            "stream": False,
        }

    @staticmethod
    def _parse_response(body: bytes, api_style: str) -> tuple[str, dict]:
        data = json.loads(body)
        if api_style == "openai":
            msg = data["choices"][0]["message"]
            content = msg.get("content") or ""
            reasoning = msg.get("reasoning_content") or ""
            text = (reasoning + content) if reasoning else content
            usage = data.get("usage", {}) or {}
            tok = {
                "tokens_prompt": usage.get("prompt_tokens", 0),
                "tokens_completion": usage.get("completion_tokens", 0),
            }
            return text, tok
        # Ollama
        text = data.get("message", {}).get("content", "")
        tok = {
            "tokens_prompt": data.get("prompt_eval_count", 0),
            "tokens_completion": data.get("eval_count", 0),
        }
        return text, tok

    # ------------------------------------------------------------------ #
    # Run
    # ------------------------------------------------------------------ #
    def run(self, workload: dict, granted_caps: dict, workdir: pathlib.Path | None = None) -> SandboxResult:
        # granted_caps unused for inference; kept for trait signature parity
        if not self._configured:
            return SandboxResult(
                status="failed", exit_code=1, output_hashes=[],
                metering={"cpu_seconds": 0, "memory_peak_mb": 0},
                error="inference_backend_unavailable",
            )
        try:
            url, api_style = self._resolve_endpoint()
        except RuntimeError as e:
            return SandboxResult(
                status="failed", exit_code=1, output_hashes=[],
                metering={"cpu_seconds": 0, "memory_peak_mb": 0}, error=str(e),
            )
        try:
            model = self._resolve_model(workload)
        except RuntimeError as e:
            return SandboxResult(
                status="failed", exit_code=1, output_hashes=[],
                metering={"cpu_seconds": 0, "memory_peak_mb": 0}, error=str(e),
            )
        try:
            prompt = self._prompt_of(workload)
        except RuntimeError as e:
            return SandboxResult(
                status="failed", exit_code=1, output_hashes=[],
                metering={"cpu_seconds": 0, "memory_peak_mb": 0}, error=str(e),
            )

        payload = self._build_payload(prompt, model, api_style)
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=granted_caps.get("time_limit_s", 60)) as resp:
                body = resp.read()
                status = resp.status
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:1000]
            return SandboxResult(
                status="failed", exit_code=e.code, output_hashes=[],
                metering={"cpu_seconds": round(time.monotonic() - t0, 3), "memory_peak_mb": 0},
                error=f"inference_request_failed: {detail}",
            )
        except Exception as e:  # unreachable backend, timeout, etc.
            return SandboxResult(
                status="failed", exit_code=1, output_hashes=[],
                metering={"cpu_seconds": round(time.monotonic() - t0, 3), "memory_peak_mb": 0},
                error=f"inference_backend_unavailable: {e}",
            )
        if status != 200:
            return SandboxResult(
                status="failed", exit_code=status, output_hashes=[],
                metering={"cpu_seconds": round(time.monotonic() - t0, 3), "memory_peak_mb": 0},
                error=f"inference_request_failed: status {status}",
            )

        try:
            completion, tok = self._parse_response(body, api_style)
        except Exception as e:
            return SandboxResult(
                status="failed", exit_code=1, output_hashes=[],
                metering={"cpu_seconds": round(time.monotonic() - t0, 3), "memory_peak_mb": 0},
                error=f"inference_response_parse_failed: {e}",
            )

        elapsed = round(time.monotonic() - t0, 3)
        metering = {
            "cpu_seconds": elapsed,
            "memory_peak_mb": 0,
            "tokens_prompt": tok.get("tokens_prompt", 0),
            "tokens_completion": tok.get("tokens_completion", 0),
        }
        # Hash completion as model_output, per outputs spec (mirrors subprocess hashing)
        outputs_spec = workload.get("outputs", {}).get("required", [])
        algo = workload.get("outputs", {}).get("result_hash_algo", "sha256")
        output_hashes = []
        outputs_raw: dict[str, Any] = {}
        for spec_out in outputs_spec:
            name = spec_out["name"]
            val = completion if name in ("completion", "model_output") else outputs_raw.get(name)
            val_bytes = json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            if algo == "blake3":
                import blake3 as _blake3
                h = _blake3.blake3(val_bytes).hexdigest()
                hash_str = f"blake3:{h}"
            else:
                hash_str = f"sha256:{hashlib.sha256(val_bytes).hexdigest()}"
            output_hashes.append({"name": name, "hash": hash_str})
            outputs_raw[name] = completion
        return SandboxResult(
            status="succeeded", exit_code=0, output_hashes=output_hashes,
            metering=metering, outputs_raw=outputs_raw,
        )
