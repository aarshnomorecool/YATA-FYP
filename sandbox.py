from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path

MAX_OUTPUT_BYTES = 1_000_000

# Variables the child is allowed to inherit. Everything else (API keys, tokens,
# cloud credentials in the parent shell) is dropped.
_ENV_ALLOWLIST = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE", "LANG", "NODE_PATH")


@dataclass(slots=True)
class SandboxResult:
    exit_code: int
    output: str
    timed_out: bool
    backend: str
    isolated: bool  # True only when the OS/container enforces the boundary, not just this module


class SandboxBackend:
    name = "base"
    isolated = False

    def available(self) -> bool:
        raise NotImplementedError

    def run(self, argv: list[str], workdir: Path, *, timeout: int = 30, network: bool = False) -> SandboxResult:
        raise NotImplementedError


def _scrubbed_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {key: os.environ[key] for key in _ENV_ALLOWLIST if key in os.environ}
    if extra:
        env.update(extra)
    return env


def _kill_tree(process: subprocess.Popen) -> None:
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        process.kill()


class LocalProcessBackend(SandboxBackend):
    """Runs the command as a child process of the caller. It bounds time, output
    size, working directory and environment, but it does NOT block network or
    filesystem access outside workdir -- results are marked isolated=False so
    reports never overstate the guarantee."""

    name = "local-process"
    isolated = False

    def available(self) -> bool:
        return True

    def run(self, argv: list[str], workdir: Path, *, timeout: int = 30, network: bool = False) -> SandboxResult:
        workdir = Path(workdir).resolve()
        if not workdir.is_dir():
            return SandboxResult(-1, f"workdir does not exist: {workdir}", False, self.name, self.isolated)

        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
        process = subprocess.Popen(
            argv,
            cwd=workdir,
            env=_scrubbed_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=creationflags,
        )

        chunks: list[bytes] = []

        def _drain() -> None:
            total = 0
            assert process.stdout is not None
            for chunk in iter(lambda: process.stdout.read(4096), b""):
                if total < MAX_OUTPUT_BYTES:
                    chunks.append(chunk[: MAX_OUTPUT_BYTES - total])
                total += len(chunk)

        reader = threading.Thread(target=_drain, daemon=True)
        reader.start()

        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_tree(process)
            process.wait()
        reader.join(timeout=2)

        output = b"".join(chunks).decode("utf-8", errors="replace")
        return SandboxResult(process.returncode, output, timed_out, self.name, self.isolated)


class DockerBackend(SandboxBackend):
    """Runs the command in a throwaway container: no network by default, no
    capabilities, read-only root, workdir mounted read-only, memory/CPU/pid caps."""

    name = "docker"
    isolated = True

    def __init__(self, image: str = "python:3.13-slim") -> None:
        self.image = image

    def available(self) -> bool:
        if shutil.which("docker") is None:
            return False
        try:
            probe = subprocess.run(
                ["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return probe.returncode == 0

    def run(self, argv: list[str], workdir: Path, *, timeout: int = 30, network: bool = False) -> SandboxResult:
        workdir = Path(workdir).resolve()
        command = [
            "docker", "run", "--rm",
            "--network", "bridge" if network else "none",
            "--cap-drop", "ALL",
            "--read-only",
            "--tmpfs", "/tmp",
            "--memory", "512m",
            "--cpus", "1",
            "--pids-limit", "128",
            "-v", f"{workdir}:/workspace:ro",
            "-w", "/workspace",
            self.image,
            *argv,
        ]
        try:
            completed = subprocess.run(
                command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout + 5, check=False
            )
        except subprocess.TimeoutExpired as exc:
            partial = (exc.stdout or b"")[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
            return SandboxResult(-1, partial, True, self.name, self.isolated)
        output = completed.stdout[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
        return SandboxResult(completed.returncode, output, False, self.name, self.isolated)


def get_backend(prefer_isolated: bool = True) -> SandboxBackend:
    if prefer_isolated:
        docker = DockerBackend()
        if docker.available():
            return docker
    return LocalProcessBackend()
