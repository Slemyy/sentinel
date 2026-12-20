from __future__ import annotations

from dataclasses import replace
from decimal import ROUND_HALF_UP, Decimal

from sentinel.analysis.detection.model import Threat
from sentinel.analysis.risk.alerts import alert_factors, cve_factors
from sentinel.analysis.risk.dns import dns_factors, episode_counts
from sentinel.analysis.risk.levels import load_weights, risk_level
from sentinel.analysis.risk.reputation import reputation_factors
from sentinel.config import Settings


def score_threats(
    threats: list[Threat], settings: Settings, weights: dict | None = None
) -> list[Threat]:
    """Возвращает копии обнаружений с оценкой и вкладом каждого фактора."""
    if weights is None:
        weights = load_weights(settings.risk_weights_path)
    ordered = sorted(threats, key=lambda t: t.start)
    dns = [t for t in ordered if t.kind == "dns_anomaly"]
    counts = iter(episode_counts(dns, settings.dns_episode_window_seconds))
    scored = []
    for threat in ordered:
        metrics = threat.metrics
        missing = []
        if threat.kind == "dns_anomaly":
            source = "dns"
            episodes = next(counts)
            metrics = {**metrics, "episodes": episodes}
            parts = dns_factors(threat, episodes, settings, weights[source])
        elif threat.kind == "suricata_alert":
            source = "alert"
            parts = alert_factors(metrics, settings, weights[source])
            if metrics.get("severity") is None:
                missing.append("severity")
            if "frequency" not in parts:
                missing.append("signature_id")
            # Для каждой CVE сохраняем сведения о пробелах, даже если победила сигнатура.
            for cve, report in metrics["vulners"].items():
                candidate = cve_factors(
                    report, metrics["cve_peaks"][cve], weights["vulnerability"]
                )
                missing.extend(
                    f"{cve}.{key}"
                    for key in ("cvss", "epss", "kev")
                    if key not in candidate
                )
                if sum(candidate.values()) > sum(parts.values()):
                    source, parts = cve, candidate
        elif threat.kind in ("ip_reputation", "domain_reputation", "sha256_reputation"):
            source = "reputation"
            parts = reputation_factors(metrics, settings, weights[source])
            missing = [key for key in weights[source] if key not in parts]
        else:
            raise ValueError(f"Неизвестный тип угрозы {threat.kind}")

        # Классифицируем по тому же округлённому баллу, который увидит пользователь.
        total = min(100.0, sum(parts.values()))
        score = float(
            Decimal(str(total)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
        )
        scored.append(
            replace(
                threat,
                metrics=metrics,
                risk_score=score,
                risk_level=risk_level(score, settings),
                risk_source=source,
                risk_factors=parts,
                missing_factors=missing,
            )
        )
    return scored
