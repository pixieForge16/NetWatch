import logging
from logging.handlers import RotatingFileHandler
from config import LOG_BACKUP_COUNT, LOG_MAX_BYTES, user_data_dir

def configure_logging():
    logger = logging.getLogger("netwatch")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = RotatingFileHandler(user_data_dir() / "netwatch.log", maxBytes=LOG_MAX_BYTES, backupCount=LOG_BACKUP_COUNT, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        logger.addHandler(handler)
    return logger
