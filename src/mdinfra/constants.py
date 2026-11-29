from pathlib import Path

PROJECT_NAME = "mdinfra"

CACHE_PATH = Path("/var/cache") / PROJECT_NAME
CONFIG_PATH = Path("/etc") / PROJECT_NAME
LIBEXEC_PATH = Path("/usr/local/libexec") / PROJECT_NAME
LOG_PATH = Path("/var/log") / PROJECT_NAME
RUNTIME_PATH = Path("/run") / PROJECT_NAME
STATE_PATH = Path("/var/lib") / PROJECT_NAME
PUBLISHED_CERTIFICATES_PATH = STATE_PATH / "certificates"
CERTIFICATE_SUBSCRIBERS_PATH = CONFIG_PATH / "certificates" / "subscribers.json"
