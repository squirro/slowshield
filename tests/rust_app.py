"""Run the integration tests against the Rust binary: the same tests over HTTP, with a clock the tests set.

    cargo build --manifest-path rust/Cargo.toml --features test-hooks
    SLOWSHIELD_BIN=rust/target/debug/slowshield uv run pytest tests/integration/test_pypi.py

Tests that reach into the Python app's internals, or cover what 0.1 drops, carry the `python_only` marker.
"""

from __future__ import annotations

import asyncio
import http.client
import json
import os
import sqlite3
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from fakeupstream import FakeUpstream
from fakeupstream.testing import free_port

BINARY = os.environ.get("SLOWSHIELD_BIN")


def to_toml(value: Any) -> str:
    """An inline TOML value (JSON's strings, numbers and booleans are TOML's)."""
    if isinstance(value, dict):
        return "{" + ", ".join(f"{json.dumps(k)} = {to_toml(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(to_toml(v) for v in value) + "]"
    return json.dumps(value)


@dataclass
class RawResult:
    """AsgiResult's fields (tests/conftest.py)."""

    status: int | None
    headers: dict[str, str]
    body: bytes
    error: BaseException | None


async def raw_get(url: str, path: str, *, method: str, headers: dict[str, str]) -> RawResult:
    """One request with the path sent as it is, and what arrived even if the connection breaks midway."""

    def ask() -> RawResult:
        conn = http.client.HTTPConnection(url.removeprefix("http://"), timeout=15)
        try:
            conn.request(method, path, headers={"Host": "slowshield.test", **headers})
            r = conn.getresponse()
            hdrs = {k.lower(): v for k, v in r.getheaders()}
            try:
                return RawResult(r.status, hdrs, r.read(), None)
            except http.client.IncompleteRead as exc:
                return RawResult(r.status, hdrs, exc.partial, exc)
        finally:
            conn.close()

    return await asyncio.to_thread(ask)


class HttpClock:
    """FrozenClock's interface, setting the clock of the running binary."""

    def __init__(self, url: str, now: float) -> None:
        self._url = url
        self.set(now)

    def now(self) -> float:
        return self._now

    def set(self, now: float) -> None:
        self._now = now
        httpx.get(f"{self._url}/_test/clock?{now}").raise_for_status()

    def advance(self, seconds: float) -> None:
        self.set(self._now + seconds)


class RustRunning:
    """Running's interface (tests/conftest.py) over a separate process."""

    def __init__(self, config: dict[str, Any], fake: FakeUpstream, *, now: float, host: str) -> None:
        self.data_dir = Path(config["data_dir"])
        self.data_dir.mkdir(parents=True, exist_ok=True)
        port = free_port()
        self.url = f"http://127.0.0.1:{port}"
        config = {**config, "bind_address": f"127.0.0.1:{port}"}
        path = self.data_dir / "config.toml"
        path.write_text("".join(f"{k} = {to_toml(v)}\n" for k, v in config.items()))
        self.log = open(self.data_dir / "server.log", "wb")  # noqa: SIM115 - closed in stop()
        assert BINARY is not None
        self.process = subprocess.Popen(  # noqa: S603 - the binary under test
            [BINARY, "serve", "--config", str(path)], stdout=self.log, stderr=subprocess.STDOUT
        )
        self._wait_until_ready()
        self.fake = fake
        self.clock = HttpClock(self.url, now)
        self.client = httpx.AsyncClient(base_url=self.url, headers={"Host": host})
        self.app = self.url  # for asgi_get
        self.extra: dict[str, Any] = {}

    def _wait_until_ready(self) -> None:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and self.process.poll() is None:
            try:
                if httpx.get(f"{self.url}/readyz").status_code == 200:
                    return
            except httpx.TransportError:
                time.sleep(0.01)
        self.process.kill()
        raise RuntimeError((self.data_dir / "server.log").read_text())

    async def drain(self) -> None:
        r = await self.client.get("/_test/flush")
        r.raise_for_status()

    async def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        conn = sqlite3.connect(self.data_dir / "slowshield.db")
        try:
            with conn:
                conn.execute(sql, params)
        finally:
            conn.close()

    def rows(self, sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
        conn = sqlite3.connect(self.data_dir / "slowshield.db")
        try:
            return [tuple(r) for r in conn.execute(sql, params)]
        finally:
            conn.close()

    async def stop(self) -> None:
        await self.client.aclose()
        self.process.terminate()
        try:
            self.process.wait(15)
        finally:
            self.process.kill()
            self.log.close()
