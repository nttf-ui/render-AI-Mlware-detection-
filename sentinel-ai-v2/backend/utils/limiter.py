"""
utils/limiter.py
Shared rate limiter instance for all routers.
"""
from slowapi import Limiter
from slowapi.util import get_remote_address

# Use a non-existent config file path to prevent Starlette's Config
# from trying to read the .env file (which may have encoding issues on Windows).
# We handle .env loading ourselves via python-dotenv in main.py.
limiter = Limiter(
    key_func=get_remote_address,
    config_filename="_no_such_file_",
)
