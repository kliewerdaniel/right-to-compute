"""Container isolation sandbox (Docker/Podman) — ADR-006.

Runs untrusted workloads inside a hard-isolation container:

  --read-only               no writable rootfs
  --cap-drop ALL            no Linux capabilities
  --security-opt no-new-privileges
  --user 1000:1000         non-root
  --network none            (unless granted delegation permits egress)
  --memory <mb>m            from granted_capabilities
  --cpus <cores>            from granted_capabilities
  scratch workdir mounted read-write (no identity key mounted)

FAIL-CLOSED: if no container runtime is available, run() returns a `failed`
result with `error=container_runtime_unavailable`. It NEVER falls back to the
non-isolated SubprocessSandbox — running untrusted code non-isolated because
isolation was requested-but-unavailable is a security regression, not a
graceful degradation.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import pathlib
import tempfile
import time
import json

from .subprocess import Sandbox, SandboxResult


def _detect_runtime() -> tuple[str | None, bool]:
    """Return (runtime_bin, binary_present).

    Prefers podman if present (rootless, daemonless), else docker.
    binary_present is True when a runtime binary exists on PATH.
    Whether the runtime can actually execute (daemon reachable) is checked
    separately by `_daemon_reachable` — `available` requires both.
    """
    for candidate in ("podman", "docker"):
        bin_path = shutil.which(candidate)
        if bin_path:
            return candidate, True
    return None, False


class ContainerSandbox(Sandbox):
    """Isolated execution backend behind the Sandbox trait (kind='container')."""

    kind = "container"

    def __init__(self, runtime: str | None = None):
        bin_path, binary_present = _detect_runtime()
        self.runtime_bin = runtime or bin_path
        self._binary_present = binary_present and self.runtime_bin is not None
        self._daemon_ok = self._daemon_reachable() if self._binary_present else False

    @property
    def available(self) -> bool:
        """True only when a runtime binary exists AND its daemon is reachable.

        If the daemon is down (e.g. docker binary present but daemon stopped),
        this is False so run() fails closed rather than attempting execution.
        """
        return self._binary_present and self._daemon_ok

    def _daemon_reachable(self) -> bool:
        if not self.runtime_bin:
            return False
        try:
            proc = subprocess.run(
                [self.runtime_bin, "info"],
                capture_output=True,
                timeout=10,
            )
            return proc.returncode == 0
        except Exception:
            return False

    def _runtime_version_ok(self) -> bool:
        return self.available

    def _build_run_args(self, workload: dict, granted: dict, scratch: pathlib.Path) -> list[str]:
        """Construct the `run` argv with hard isolation. Security-critical.

        Returns the full command list beginning with the runtime binary.
        Emits no host bind mount of the node identity key; only `scratch` is mounted.
        """
        image = (
            workload.get("requirements", {}).get("runtime", {}).get("image")
            or workload.get("artifact", {}).get("image_ref")
            or "rtc-runtime:latest"
        )
        args = [self.runtime_bin, "run", "--rm"]

        # Hard isolation floor
        args += ["--read-only"]
        args += ["--cap-drop", "ALL"]
        args += ["--security-opt", "no-new-privileges"]
        args += ["--user", "1000:1000"]

        # Network: default none unless delegation permits egress
        net = granted.get("network", "none")
        if net and net != "none":
            # egress permitted by grant — do not force none
            pass
        else:
            args += ["--network", "none"]

        # Resource ceilings
        mem_mb = granted.get("memory_mb")
        if mem_mb:
            args += ["--memory", f"{int(mem_mb)}m"]
        cpus = granted.get("cpu_cores")
        if cpus:
            args += ["--cpus", str(cpus)]

        # Time limit via granted time_limit_s (enforced by runner timeout too)
        # Scratch mount: read-write, no host identity key mounted
        args += ["--mount", f"type=bind,source={scratch},target=/work,readonly=false"]

        args += [image]
        # Entrypoint inside the image consumes /work/workload.py (for container kind)
        return args

    def run(self, workload: dict, granted_caps: dict, workdir: pathlib.Path) -> SandboxResult:
        granted = granted_caps
        if not self.available or not self._runtime_version_ok():
            return SandboxResult(
                status="failed",
                exit_code=1,
                output_hashes=[],
                metering={"cpu_seconds": 0, "memory_peak_mb": 0},
                error="container_runtime_unavailable",
            )

        t0 = time.monotonic()
        with tempfile.TemporaryDirectory() as td:
            scratch = pathlib.Path(td)
            # For container kind, write the workload source to scratch so the image can run it
            if workload.get("kind") == "container":
                artifact = workload.get("artifact", {})
                if artifact.get("kind") == "inline" and artifact.get("inline_b64"):
                    import base64
                    (scratch / "workload.py").write_text(
                        base64.b64decode(artifact["inline_b64"]).decode("utf-8")
                    )
            args = self._build_run_args(workload, granted, scratch)
            time_limit = granted.get("time_limit_s", 30)
            try:
                proc = subprocess.run(
                    args,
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
            # Read outputs produced inside container at /work/outputs.json
            outputs_path = scratch / "outputs.json"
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
            import hashlib
            outputs_spec = workload.get("outputs", {}).get("required", [])
            algo = workload.get("outputs", {}).get("result_hash_algo", "sha256")
            output_hashes = []
            for spec_out in outputs_spec:
                name = spec_out["name"]
                val = outputs_raw.get(name)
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
