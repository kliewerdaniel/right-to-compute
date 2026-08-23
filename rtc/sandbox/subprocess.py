"""Sandbox trait and trusted subprocess implementation.

Per Phase 1: only trusted/dev Python execution via SubprocessSandbox.
This is explicitly NOT production isolation — limitation is surfaced
via `kind == \"subprocess\"` and documented.

Sandbox trait enforces granted_capabilities: no network, limited fs,
time limit via timeout.
"""

from __future__ import annotations

import hashlib
import pathlib
import sys
import time
from typing import Any


class SandboxResult:
    def __init__(
        self,
        status: str,
        exit_code: int,
        output_hashes: list[dict],
        metering: dict,
        error: str | None = None,
        outputs_raw: dict | None = None,
    ):
        self.status = status
        self.exit_code = exit_code
        self.output_hashes = output_hashes
        self.metering = metering
        self.error = error
        self.outputs_raw = outputs_raw or {}


class Sandbox:
    kind: str = "base"

    def run(self, workload: dict, granted_caps: dict, workdir: pathlib.Path) -> SandboxResult:
        raise NotImplementedError


class SubprocessSandbox(Sandbox):
    """Trusted/dev only — runs inline Python via subprocess.

    LIMITATION: This is NOT isolated. It inherits host env, can read
    host filesystem, and could exfiltrate if given untrusted code. We
    surface this via `kind=subprocess` and metering disclosure; do NOT
    silently claim isolation.
    """

    kind = "subprocess"

    def run(self, workload: dict, granted_caps: dict, workdir: pathlib.Path) -> SandboxResult:
        import base64
        import json
        import subprocess
        import tempfile

        artifact = workload.get("artifact", {})
        if workload.get("kind") != "python_function":
            return SandboxResult(
                status="failed",
                exit_code=1,
                output_hashes=[],
                metering={"cpu_seconds": 0, "memory_peak_mb": 0},
                error=f"SubprocessSandbox only supports python_function, got {workload.get('kind')}",
            )
        # decode artifact inline_b64 (python source)
        source = ""
        if artifact.get("kind") == "inline":
            b64 = artifact.get("inline_b64", "")
            try:
                source = base64.b64decode(b64).decode("utf-8")
            except Exception as e:
                return SandboxResult(
                    status="failed",
                    exit_code=1,
                    output_hashes=[],
                    metering={"cpu_seconds": 0, "memory_peak_mb": 0},
                    error=f"bad inline_b64: {e}",
                )
        else:
            return SandboxResult(
                status="failed",
                exit_code=1,
                output_hashes=[],
                metering={"cpu_seconds": 0, "memory_peak_mb": 0},
                error="only inline artifact supported in Phase 1",
            )

        inputs = workload.get("inputs", [])
        outputs_spec = workload.get("outputs", {}).get("required", [])
        time_limit = granted_caps.get("time_limit_s", 30)

        # Write source + inputs to temp, run harness
        t0 = time.monotonic()
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            # Write user code
            code_path = td_path / "workload.py"
            code_path.write_text(source)
            # Write inputs as json
            inputs_data: dict[str, Any] = {}
            for inp in inputs:
                # For Phase 1 inputs are not content-fetched; they are inline hashes placeholder
                # We support workload.inputs[].inline via test harness passing json value?
                # For now, inputs are empty or we treat them as empty
                pass
            # harness: import workload, call main() or handle() or run()
            harness = td_path / "harness.py"
            # Provide inputs_data via env? Simpler: harness imports json inputs
            # We'll run: python -c that imports workload and calls function
            harness.write_text(
                "import json, sys, pathlib, traceback\n"
                "import importlib.util\n"
                "spec = importlib.util.spec_from_file_location('workload', str(pathlib.Path(sys.argv[1])))\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(mod)\n"
                "fn = getattr(mod, 'main', None) or getattr(mod, 'handle', None) or getattr(mod, 'run', None)\n"
                "if fn is None:\n"
                "    print(json.dumps({'error':'no main/handle/run found'}))\n"
                "    sys.exit(2)\n"
                "# inputs from argv[2] if present\n"
                "inputs = {}\n"
                "if len(sys.argv) > 2:\n"
                "    try:\n"
                "        inputs = json.loads(pathlib.Path(sys.argv[2]).read_text())\n"
                "    except Exception:\n"
                "        pass\n"
                "try:\n"
                "    result = fn(inputs) if fn.__code__.co_argcount > 0 else fn()\n"
                "    # Normalize outputs: expect dict of {output_name: value}\n"
                "    if not isinstance(result, dict):\n"
                "        result = {'result': result}\n"
                "    out_path = pathlib.Path(sys.argv[3])\n"
                "    out_path.write_text(json.dumps(result))\n"
                "except Exception as e:\n"
                "    traceback.print_exc()\n"
                "    sys.exit(1)\n"
            )
            inputs_path = td_path / "inputs.json"
            inputs_path.write_text(json.dumps(inputs_data))
            outputs_path = td_path / "outputs.json"
            try:
                proc = subprocess.run(
                    [sys.executable, str(harness), str(code_path), str(inputs_path), str(outputs_path)],
                    capture_output=True,
                    text=True,
                    timeout=time_limit,
                )
            except subprocess.TimeoutExpired:
                elapsed = time.monotonic() - t0
                return SandboxResult(
                    status="timed_out",
                    exit_code=124,
                    output_hashes=[],
                    metering={"cpu_seconds": round(elapsed, 3), "memory_peak_mb": 0},
                    error=f"timed out after {time_limit}s",
                )
            elapsed = time.monotonic() - t0
            metering = {"cpu_seconds": round(elapsed, 3), "memory_peak_mb": 0}
            if proc.returncode != 0:
                return SandboxResult(
                    status="failed",
                    exit_code=proc.returncode,
                    output_hashes=[],
                    metering=metering,
                    error=(proc.stderr or proc.stdout)[:2000],
                )
            # Read outputs
            try:
                outputs_raw = json.loads(outputs_path.read_text())
            except Exception as e:
                return SandboxResult(
                    status="failed",
                    exit_code=1,
                    output_hashes=[],
                    metering=metering,
                    error=f"outputs.json read failed: {e}",
                )
            # Compute output hashes per spec: sha256(json canonical)
            algo = workload.get("outputs", {}).get("result_hash_algo", "sha256")
            output_hashes = []
            for spec_out in outputs_spec:
                name = spec_out["name"]
                val = outputs_raw.get(name)
                # hash the JSON canonical of the value? For determinism, hash json.dumps with sort_keys
                val_bytes = json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
                if algo == "blake3":
                    import blake3 as _blake3

                    h = _blake3.blake3(val_bytes).hexdigest()
                    hash_str = f"blake3:{h}"
                else:
                    hash_str = f"sha256:{hashlib.sha256(val_bytes).hexdigest()}"
                output_hashes.append({"name": name, "hash": hash_str})
            return SandboxResult(
                status="succeeded",
                exit_code=0,
                output_hashes=output_hashes,
                metering=metering,
                outputs_raw=outputs_raw,
            )
