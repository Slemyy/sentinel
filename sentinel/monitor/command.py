from __future__ import annotations

import logging
import signal
import time
from argparse import Namespace
from contextlib import ExitStack, closing
from dataclasses import replace
from threading import Event

from sentinel.analysis.detection.stats import source_stats
from sentinel.config import Settings
from sentinel.logger import monitoring_logs
from sentinel.monitor.enrichment import Enrichment
from sentinel.monitor.output import period_summary, startup
from sentinel.monitor.reactions import Reactions
from sentinel.monitor.reader import Reader
from sentinel.monitor.state import Checkpoint
from sentinel.monitor.terminal import controls, quiet_input
from sentinel.monitor.window import Window
from sentinel.reporting.command import save_report
from sentinel.reporting.model import build_report

logger = logging.getLogger(__name__)


def read_period(
    reader: Reader,
    worker: Enrichment,
    window: Window,
    reactions: Reactions,
    started: float,
    stop: Event,
) -> bool:
    """Возвращает True после последнего чтения при остановке."""
    settings = window.settings
    next_batch = started + settings.follow_batch_interval
    analyzed = window.first
    while True:
        # Сигнал во время сохранения отчёта требует ещё одного опроса.
        final = stop.is_set()
        lines = reader.poll()
        window.add(lines)
        now = time.monotonic()
        if final or (window.total and now - started >= settings.follow_report_interval):
            return final
        if now >= next_batch:
            updated = worker.advance(window)
            if updated or len(window.rows) > analyzed:
                reactions.update(window.changes())
                analyzed = len(window.rows)
            next_batch = now + settings.follow_batch_interval
        stop.wait(settings.follow_poll_interval)


def monitor(args: Namespace, settings: Settings, stop: Event):
    settings = replace(settings, cvss_threshold=args.cvss_threshold)
    with monitoring_logs(), ExitStack() as stack:
        state = stack.enter_context(closing(Checkpoint(settings.cache_dir, args.log)))
        position, context = state.load()
        reader = stack.enter_context(closing(Reader(args.log, position)))
        worker = stack.enter_context(
            closing(
                Enrichment(
                    settings,
                    offline=args.offline,
                    domains=args.domains,
                    hashes=args.hashes,
                )
            )
        )
        startup(args, settings, position.offset if position else 0)
        controls(menu=args.menu, colors=settings.console_colors)
        while True:
            window = Window(settings, context)
            reactions = Reactions(
                settings,
                telegram=args.telegram,
                preview=args.dry_run,
                force=args.force_notify,
                baseline=window.baseline,
            )
            started = time.monotonic()
            vt, vulners = worker.vt.remaining, worker.vulners.remaining
            final = read_period(reader, worker, window, reactions, started, stop)
            if window.total and reader.position:
                if final:
                    logger.info(
                        "Остановка мониторинга. Завершаю проверки и сохраняю отчёт…"
                    )
                worker.finish(window)
                reactions.update(window.changes())
                sources = source_stats(
                    window.frame(window.first),
                    vt - worker.vt.remaining,
                    vulners - worker.vulners.remaining,
                )
                sources["suricata"] = window.stats()
                report = build_report(
                    list(reactions.items.values()),
                    sources,
                    log=args.log,
                    duration=time.monotonic() - started,
                    offline=args.offline,
                    domains=args.domains,
                    hashes=args.hashes,
                    telegram=args.telegram and settings.telegram_enabled,
                    preview=args.dry_run,
                    cvss_threshold=args.cvss_threshold,
                )
                report.metadata["follow"] = True
                path = save_report(
                    report, args.output, args.format, charts=not args.no_charts
                )
                # До успешной записи отчёта повторный запуск может перечитать пакет.
                context = window.context()
                state.save(reader.position, context)
                period_summary(report, path)
                if not stop.is_set():
                    controls(menu=args.menu, colors=settings.console_colors, brief=True)
            if final:
                break
    logger.info("Мониторинг остановлен")


def follow(args: Namespace, settings: Settings):
    stop = Event()

    def request_stop(signum, frame):
        stop.set()

    with ExitStack() as stack:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(sig, request_stop)
            stack.callback(signal.signal, sig, previous)
        with quiet_input():
            monitor(args, settings, stop)
