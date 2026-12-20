from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import timedelta
from ipaddress import ip_address

import pandas as pd

from sentinel.analysis.detection.model import Threat
from sentinel.config import Settings


def subdomains(names: list[str]) -> set[tuple[str, str]]:
    """Разбивает a.lab.example.org на родителя lab.example.org и метку a."""
    pairs = set()
    for name in names:
        if not isinstance(name, str):
            continue
        try:
            domain = name.strip().encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            continue
        labels = domain.split(".")
        if len(labels) < 3 or not all(labels) or domain.endswith(".arpa"):
            continue
        try:
            ip_address(domain)
        except ValueError:
            pairs.add((".".join(labels[1:]), labels[0]))
    return pairs


def detect_dns(events: pd.DataFrame, settings: Settings) -> list[Threat]:
    """Ищет всплески запросов и серии уникальных поддоменов для каждого IP."""
    dns = events.loc[events["event_type"] == "dns", :].sort_values("timestamp")
    duration = timedelta(seconds=settings.dns_window_seconds)
    threats: list[Threat] = []

    for ip, group in dns.groupby("src_ip"):
        window = deque()
        counts: dict[str, Counter[str]] = defaultdict(Counter)
        episode = None
        first_index = 0
        requests = group[["timestamp", "domains"]].itertuples(index=False, name=None)
        for index, (now, names) in enumerate(requests):
            # Левая граница открыта. Запрос ровно минуту назад уже вне окна.
            while window and now - window[0][0] >= duration:
                _, expired = window.popleft()
                for parent, label in expired:
                    counts[parent][label] -= 1
                    if not counts[parent][label]:
                        del counts[parent][label]
                    if not counts[parent]:
                        del counts[parent]

            pairs = subdomains(names)
            window.append((now, pairs))
            for parent, label in pairs:
                counts[parent][label] += 1

            frequent = len(window) >= settings.dns_threshold
            peaks = {
                parent: len(counts[parent])
                for parent in counts
                if len(counts[parent]) >= settings.dns_subdomain_threshold
            }
            if not frequent and not peaks:
                continue

            # Окна с общими запросами образуют один эпизод.
            start = window[0][0]
            if episode is None or start > episode.end:
                first_index = index + 1 - len(window)
                episode = Threat(
                    kind="dns_anomaly",
                    subject=str(ip),
                    src_ip=str(ip),
                    start=start,
                    end=now,
                    reasons=[],
                    event_count=len(window),
                    metrics={
                        "window_seconds": settings.dns_window_seconds,
                        "peak_requests": len(window),
                        "subdomains": {},
                        "dns_windows": {},
                    },
                )
                threats.append(episode)
            else:
                episode.event_count = index - first_index + 1
                episode.end = now
            metrics = episode.metrics
            # При равном числе запросов достаточно окна с наибольшим разнообразием.
            windows = metrics["dns_windows"]
            unique = max((len(labels) for labels in counts.values()), default=0)
            windows[len(window)] = max(windows.get(len(window), 0), unique)
            metrics["peak_requests"] = max(metrics["peak_requests"], len(window))
            if frequent and "dns_frequency" not in episode.reasons:
                episode.reasons.append("dns_frequency")
            if peaks and "dns_subdomains" not in episode.reasons:
                episode.reasons.append("dns_subdomains")
            for parent, count in peaks.items():
                previous = metrics["subdomains"].get(parent, 0)
                metrics["subdomains"][parent] = max(previous, count)

    return sorted(threats, key=lambda threat: threat.start)
