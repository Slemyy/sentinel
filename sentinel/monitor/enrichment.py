from __future__ import annotations

import logging
from concurrent.futures import Future, ThreadPoolExecutor
from contextvars import copy_context
from dataclasses import replace

from sentinel.analysis.correlation import correlate_events
from sentinel.config import Settings
from sentinel.monitor.window import Window
from sentinel.sources.suricata import COLUMNS
from sentinel.sources.virustotal import VirusTotalClient
from sentinel.sources.vulners import VulnersClient

logger = logging.getLogger(__name__)


class Enrichment:
    """Один фоновый пакет. Пока он выполняется, новые строки ждут в окне."""

    def __init__(
        self, settings: Settings, *, offline: bool, domains: bool, hashes: bool
    ):
        self.offline = offline
        if offline:
            settings = replace(settings, virustotal_api_key="", vulners_api_key="")
        self.vt = VirusTotalClient(settings)
        self.vulners = VulnersClient(settings)
        self.domains = domains
        self.hashes = hashes
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.job: Future | None = None
        self.start = self.stop = 0

    def submit(self, window: Window):
        if self.job is not None:
            return
        self.start = max(self.stop, window.first)
        self.stop = len(window.rows)
        if self.start < self.stop:
            frame = window.frame(self.start).loc[:, COLUMNS]
            self.job = self.pool.submit(
                copy_context().run,
                correlate_events,
                frame,
                self.vt,
                self.vulners,
                domains=self.domains,
                hashes=self.hashes,
            )

    def collect(self, window: Window, *, wait: bool = False) -> bool:
        if self.job is None or not (wait or self.job.done()):
            return False
        try:
            result = self.job.result()
        except (ValueError, KeyError, TypeError, OSError) as error:
            logger.warning("Фоновая проверка недоступна: %s", type(error).__name__)
        else:
            fields = ["src_vt", "dest_vt", "vulners"]
            if self.domains:
                fields.append("domain_vt")
            if self.hashes:
                fields.append("file_vt")
            for row, data in zip(
                window.rows[self.start : self.stop], result[fields].to_dict("records")
            ):
                row.update(data)
        self.job = None
        return True

    def advance(self, window: Window) -> bool:
        updated = self.collect(window)
        self.submit(window)
        # В автономном режиме сразу учитываем SQLite, сетевых запросов нет.
        if self.offline:
            return self.collect(window, wait=True) or updated
        return updated

    def finish(self, window: Window):
        self.collect(window, wait=True)
        self.submit(window)
        self.collect(window, wait=True)
        self.start = self.stop = 0

    def close(self):
        self.pool.shutdown()
