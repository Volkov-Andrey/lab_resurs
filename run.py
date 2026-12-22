import os

from dotenv import load_dotenv

load_dotenv()

from algocompare import create_app

app = create_app()

if __name__ == "__main__":
    app.run(
        host=os.environ.get("APP_HOST", "").strip() or "127.0.0.1",
        port=int(os.environ.get("APP_PORT", "").strip() or "5000"),
        debug=os.environ.get("APP_DEBUG", "0") == "1",
    )
