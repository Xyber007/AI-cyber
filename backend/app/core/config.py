import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    GEMINI_API_KEY: str = ""
    DATABASE_URL: str = "sqlite:///./security_engine.db"
    SECRET_KEY: str = "9a48f4b00a5bb3b195bf2dc645cd6e902b66236b2f6efadbc0dcfcbcd8c46001"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440

    class Config:
        env_file = ".env"
        extra = "ignore"

settings = Settings()
