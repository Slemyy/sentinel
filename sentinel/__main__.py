"""Полный цикл анализа, реагирования и формирования отчётов."""

from functools import partial

from sentinel.cli import run
from sentinel.reporting.command import main

if __name__ == "__main__":
    raise SystemExit(run(partial(main, prog="python -m sentinel")))
