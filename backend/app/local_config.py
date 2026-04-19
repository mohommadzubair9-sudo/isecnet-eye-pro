import os

DATABASE_URL = "sqlite+aiosqlite:///./isecnet_local.db"
SECRET_KEY = "local_dev_secret_key_isecnet_2024"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
SCAN_RESULTS_DIR = "./scan_results"
