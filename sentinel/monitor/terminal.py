"""Подсказки и ввод в интерактивном режиме мониторинга."""

import os
import sys
from contextlib import contextmanager, suppress

from sentinel.logger import supports_color


@contextmanager
def quiet_input():
    # Отключаем эхо клавиш, но оставляем обработку Ctrl+C терминалу.
    if os.name != "posix" or not sys.stdin.isatty():
        yield
        return

    import termios

    fd = sys.stdin.fileno()
    try:
        original = termios.tcgetattr(fd)
        silent = original.copy()
        silent[3] &= ~termios.ECHO
        termios.tcsetattr(fd, termios.TCSANOW, silent)
    except (OSError, termios.error):
        yield
        return

    try:
        yield
    finally:
        # Стрелки, нажатые во время наблюдения, не должны попасть в меню.
        with suppress(OSError, termios.error):
            termios.tcsetattr(fd, termios.TCSAFLUSH, original)


def controls(*, menu: bool, colors: bool, brief: bool = False):
    if not sys.stderr.isatty():
        return
    key = "[ Ctrl+C ]"
    if colors and supports_color(sys.stderr):
        key = "\033[1;7;36m Ctrl+C \033[0m"
    action = "Остановить мониторинг"
    if menu:
        action += " · затем Enter для возврата в меню"
    hint = f"  {key}  {action}"
    if not brief:
        hint += "\n  Если есть новые события, Sentinel сохранит отчёт перед выходом."
    sys.stderr.write(f"\n{hint}\n\n")
    sys.stderr.flush()
