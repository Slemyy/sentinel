import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values

RISK_LEVELS = ("low", "medium", "high", "critical")
ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Settings:
    # Скрываем ключи и данные чата при выводе настроек в журнал.
    virustotal_api_key: str = field(repr=False)
    vulners_api_key: str = field(repr=False)
    telegram_bot_token: str = field(repr=False)
    telegram_chat_id: str = field(repr=False)

    telegram_timeout: int
    telegram_emoji_set: str
    telegram_message_limit: int
    notify_min_level: str
    block_min_level: str

    # Пути к журналам и отчётам
    suricata_log_path: Path
    report_dir: Path
    log_dir: Path
    cache_dir: Path
    follow_poll_interval: int
    follow_batch_interval: int
    follow_report_interval: int
    log_level: str
    console_log_level: str
    file_log_level: str
    console_colors: bool
    log_max_bytes: int
    log_backup_count: int

    # Лимиты запросов и сроки действия кеша
    virustotal_request_interval: int
    virustotal_cache_ttl_hours: int
    virustotal_max_requests: int
    vulners_cache_ttl_hours: int
    vulners_max_requests: int

    # Пороги анализа и тайм-аут запросов
    cvss_threshold: float
    dns_threshold: int
    dns_window_seconds: int
    dns_subdomain_threshold: int
    reputation_episode_seconds: int
    vt_malicious_threshold: int
    vt_suspicious_threshold: int
    alert_repeat_threshold: int
    alert_window_seconds: int
    alert_severity_threshold: int
    epss_threshold: float
    request_timeout: int

    # Параметры оценки риска
    risk_weights_path: Path
    risk_medium_threshold: int
    risk_high_threshold: int
    risk_critical_threshold: int
    dns_episode_window_seconds: int
    vt_malicious_saturation: int
    vt_suspicious_saturation: int
    alert_repeat_saturation: int

    @property
    def telegram_enabled(self) -> bool:
        return bool(self.telegram_bot_token and self.telegram_chat_id)


def read_values(env_file: Path = ROOT / ".env") -> dict:
    # Переменные окружения имеют приоритет над .env, затем идёт шаблон.
    defaults = dotenv_values(ROOT / ".env.example", interpolate=False)
    local = dotenv_values(env_file, interpolate=False)
    return {**defaults, **local, **os.environ}


def load_settings(env_file: Path = ROOT / ".env") -> Settings:
    """Загружает настройки и проверяет пути и числовые параметры."""
    return parse_settings(read_values(env_file))


def parse_settings(values: dict) -> Settings:

    def value(name: str) -> str:
        return (values.get(name) or "").strip()

    def path(name: str) -> Path:
        raw = value(name)
        if not raw:
            raise ValueError(f"{name} не может быть пустым")
        # Относительные пути не зависят от каталога запуска.
        return ROOT / Path(raw).expanduser()

    def positive_int(name: str) -> int:
        try:
            number = int(value(name))
        except ValueError:
            raise ValueError(f"{name} должен быть целым числом") from None
        if number <= 0:
            raise ValueError(f"{name} должен быть больше нуля")
        return number

    def bounded_float(name: str, maximum: int) -> float:
        try:
            number = float(value(name))
        except ValueError:
            raise ValueError(f"{name} должен быть числом") from None
        if not 0 <= number <= maximum:
            raise ValueError(f"{name} должен быть в диапазоне от 0 до {maximum}")
        return number

    def response_level(name: str) -> str:
        result = value(name).lower()
        if result not in RISK_LEVELS:
            raise ValueError(f"Недопустимый уровень {name}")
        return result

    interval = positive_int("VIRUSTOTAL_REQUEST_INTERVAL")
    if interval < 15:
        raise ValueError("VIRUSTOTAL_REQUEST_INTERVAL должен быть не меньше 15 секунд")

    def log_level(name: str, fallback: str = "") -> str:
        result = value(name).upper() or fallback
        if result not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError(f"Недопустимый уровень {name}")
        return result

    level = log_level("LOG_LEVEL")
    colors = value("CONSOLE_COLORS").lower()
    if colors not in {"true", "false"}:
        raise ValueError("CONSOLE_COLORS должен быть true или false")

    medium = positive_int("RISK_MEDIUM_THRESHOLD")
    high = positive_int("RISK_HIGH_THRESHOLD")
    critical = positive_int("RISK_CRITICAL_THRESHOLD")
    if not medium < high < critical <= 100:
        raise ValueError(
            "Ожидается RISK_MEDIUM_THRESHOLD < RISK_HIGH_THRESHOLD < RISK_CRITICAL_THRESHOLD <= 100"
        )
    saturation = positive_int("ALERT_REPEAT_SATURATION")
    if saturation < 2:
        raise ValueError("ALERT_REPEAT_SATURATION должен быть не меньше 2")

    limit = positive_int("TELEGRAM_MESSAGE_LIMIT")
    if not 1000 <= limit <= 4096:
        raise ValueError("TELEGRAM_MESSAGE_LIMIT должен быть от 1000 до 4096")

    return Settings(
        virustotal_api_key=value("VIRUSTOTAL_API_KEY"),
        vulners_api_key=value("VULNERS_API_KEY"),
        telegram_bot_token=value("TELEGRAM_BOT_TOKEN"),
        telegram_chat_id=value("TELEGRAM_CHAT_ID"),
        telegram_timeout=positive_int("TELEGRAM_TIMEOUT"),
        telegram_emoji_set=value("TELEGRAM_EMOJI_SET"),
        telegram_message_limit=limit,
        notify_min_level=response_level("NOTIFY_MIN_LEVEL"),
        block_min_level=response_level("BLOCK_MIN_LEVEL"),
        suricata_log_path=path("SURICATA_LOG_PATH"),
        report_dir=path("REPORT_DIR"),
        log_dir=path("LOG_DIR"),
        follow_poll_interval=positive_int("FOLLOW_POLL_INTERVAL"),
        follow_batch_interval=positive_int("FOLLOW_BATCH_INTERVAL"),
        follow_report_interval=positive_int("FOLLOW_REPORT_INTERVAL"),
        log_level=level,
        console_log_level=log_level("CONSOLE_LOG_LEVEL", level),
        file_log_level=log_level("FILE_LOG_LEVEL", level),
        console_colors=colors == "true",
        log_max_bytes=positive_int("LOG_MAX_BYTES"),
        log_backup_count=positive_int("LOG_BACKUP_COUNT"),
        cache_dir=path("CACHE_DIR"),
        virustotal_request_interval=interval,
        virustotal_cache_ttl_hours=positive_int("VIRUSTOTAL_CACHE_TTL_HOURS"),
        virustotal_max_requests=positive_int("VIRUSTOTAL_MAX_REQUESTS"),
        vulners_cache_ttl_hours=positive_int("VULNERS_CACHE_TTL_HOURS"),
        vulners_max_requests=positive_int("VULNERS_MAX_REQUESTS"),
        cvss_threshold=bounded_float("CVSS_THRESHOLD", 10),
        epss_threshold=bounded_float("EPSS_THRESHOLD", 1),
        dns_threshold=positive_int("DNS_THRESHOLD"),
        dns_window_seconds=positive_int("DNS_WINDOW_SECONDS"),
        dns_subdomain_threshold=positive_int("DNS_SUBDOMAIN_THRESHOLD"),
        reputation_episode_seconds=positive_int("REPUTATION_EPISODE_SECONDS"),
        vt_malicious_threshold=positive_int("VT_MALICIOUS_THRESHOLD"),
        vt_suspicious_threshold=positive_int("VT_SUSPICIOUS_THRESHOLD"),
        alert_repeat_threshold=positive_int("ALERT_REPEAT_THRESHOLD"),
        alert_window_seconds=positive_int("ALERT_WINDOW_SECONDS"),
        alert_severity_threshold=positive_int("ALERT_SEVERITY_THRESHOLD"),
        request_timeout=positive_int("REQUEST_TIMEOUT"),
        risk_weights_path=path("RISK_WEIGHTS_PATH"),
        risk_medium_threshold=medium,
        risk_high_threshold=high,
        risk_critical_threshold=critical,
        dns_episode_window_seconds=positive_int("DNS_EPISODE_WINDOW_SECONDS"),
        vt_malicious_saturation=positive_int("VT_MALICIOUS_SATURATION"),
        vt_suspicious_saturation=positive_int("VT_SUSPICIOUS_SATURATION"),
        alert_repeat_saturation=saturation,
    )
