import os
import platform
from pathlib import Path

APP_NAME = "TLS Certificate Manager"
ORG_NAME = "Bibek Ganesh"
APP_ID = "rmqtt-tls-manager"
SYSTEM = platform.system()
if SYSTEM == "Windows":
    CONFIG_DIR = Path(os.environ.get("APPDATA", Path.home() / "AppData/Roaming")) / APP_ID
    DATA_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / APP_ID
elif SYSTEM == "Darwin":
    CONFIG_DIR = Path.home() / "Library" / "Preferences" / APP_ID
    DATA_DIR = Path.home() / "Library" / "Application Support" / APP_ID
else:
    CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / APP_ID
    DATA_DIR = Path(
        os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")
    ) / APP_ID
HISTORY_FILE = DATA_DIR / "history.json"
LOG_DIR = DATA_DIR / "logs"
MANAGED_WORKSPACE_NAME = "TLS"
DEFAULT_OUTPUT_BASE = Path.home() / "Documents"
PRIVATE_VAULT_DIR = DATA_DIR / "vault"
DEFAULT_OUTPUT = PRIVATE_VAULT_DIR / MANAGED_WORKSPACE_NAME
AUTH_FILE = CONFIG_DIR / "authentication.json"
WORKSPACE_DIRECTORIES = (
    "certificate-authorities",
    "client-certificates",
    "rmqtt-tls-pane-exports",
    "server-certificates",
    "exports",
)
KEY_SIZES = (2048, 3072, 4096)
MIN_RSA_KEY_SIZE = 2048
MAX_RSA_KEY_SIZE = 16384
LISTENER_TARGETS = {
    "MQTTS": ["mqtts"],
    "WSS": ["wss"],
    "Both MQTTS and WSS": ["mqtts", "wss"],
    "General RMQTT TLS": [],
}
