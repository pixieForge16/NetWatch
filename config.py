from pathlib import Path
import os

APP_NAME = "NETWATCH"
HOST = "127.0.0.1"
PORT = 0
DEBUG = False
LOG_MAX_BYTES = 1_000_000
LOG_BACKUP_COUNT = 3

def user_data_dir():
    root = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / APP_NAME
    root.mkdir(parents=True, exist_ok=True)
    return root

def database_path():
    return user_data_dir() / "netwatch.sqlite3"
