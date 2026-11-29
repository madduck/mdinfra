from pathlib import Path

PROJECT_NAME = "mdinfra"

CACHE_PATH = Path("/var/cache") / PROJECT_NAME
LIBEXEC_PATH = Path("/usr/local/libexec") / PROJECT_NAME
LOG_PATH = Path("/var/log") / PROJECT_NAME
RUNTIME_PATH = Path("/run") / PROJECT_NAME
STATE_PATH = Path("/var/lib") / PROJECT_NAME
PUBLISHED_CERTIFICATES_PATH = STATE_PATH / "certificates"
LETSENCRYPT_CONFIG_PATH = Path("/etc/letsencrypt")
CERTIFICATE_SUBSCRIBERS_PATH = LETSENCRYPT_CONFIG_PATH / "subscribers.json"
