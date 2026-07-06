import uvicorn
import os
from dotenv import load_dotenv

load_dotenv()

if __name__ == "__main__":
    # Start FastAPI backend server using Uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
