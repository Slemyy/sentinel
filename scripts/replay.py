"""Постепенно дописывает учебные события в отдельный журнал EVE."""

import argparse
import logging
import math
import time
from pathlib import Path

logger = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / "data/eve.json")
    parser.add_argument("--output", type=Path, default=ROOT / "data/live.json")
    parser.add_argument(
        "--interval", type=float, default=0.5, help="Секунды между событиями"
    )
    args = parser.parse_args()
    if not math.isfinite(args.interval) or args.interval < 0:
        parser.error("Интервал должен быть конечным и неотрицательным")
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    count = 0
    try:
        # Не перезаписываем существующие файлы, в том числе исходный журнал.
        with args.source.open("rb") as source, args.output.open("xb") as target:
            for line in source:
                if not line.strip():
                    continue
                if count:
                    time.sleep(args.interval)
                target.write(line.rstrip(b"\r\n") + b"\n")
                target.flush()
                count += 1
    except FileExistsError:
        parser.error("Файл уже существует. Выберите новый путь через --output")
    except OSError as error:
        parser.error(str(error))
    except KeyboardInterrupt:
        logger.info("Воспроизведение остановлено")
    logger.info("Записано событий: %d | %s", count, args.output)


if __name__ == "__main__":
    main()
