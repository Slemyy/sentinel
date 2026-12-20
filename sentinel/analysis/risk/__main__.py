import logging
from collections import Counter

from sentinel.analysis.detection.command import collect_threats, detection_parser
from sentinel.analysis.risk.levels import load_weights
from sentinel.analysis.risk.scoring import score_threats
from sentinel.cli import run
from sentinel.config import Settings

logger = logging.getLogger("sentinel.analysis.risk")


def main(settings: Settings) -> None:
    parser = detection_parser(settings)
    parser.description = "Оценка риска обнаруженных угроз"
    parser.add_argument(
        "--details",
        action="store_true",
        help="Показать вклад факторов и недостающие данные",
    )
    args = parser.parse_args()
    try:
        weights = load_weights(settings.risk_weights_path)
    except ValueError as error:
        parser.error(str(error))

    threats = score_threats(collect_threats(args, settings), settings, weights)
    for threat in threats:
        logger.info(
            "%s | %s | %.1f | %s | %s",
            threat.start,
            threat.risk_level,
            threat.risk_score,
            threat.subject,
            threat.risk_source,
        )
        if args.details:
            factors = ", ".join(
                f"{key}={value:.3f}" for key, value in threat.risk_factors.items()
            )
            logger.info(
                "Вклад: %s | нет данных: %s",
                factors,
                ", ".join(threat.missing_factors) or "—",
            )
    counts = Counter(t.risk_level for t in threats)
    logger.info(
        "Всего: %d | low: %d | medium: %d | high: %d | critical: %d",
        len(threats),
        counts["low"],
        counts["medium"],
        counts["high"],
        counts["critical"],
    )


if __name__ == "__main__":
    raise SystemExit(run(main))
