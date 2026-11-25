import datetime


def now_iso() -> str:
    """UTC timestamp with millisecond precision - parses under OpenSearch's default dynamic date
    detection, so `last_checked`/`first_seen`/`last_seen` are mapped as real dates."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
