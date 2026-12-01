
import os
from pathlib import Path

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory, redirect

PROJECT_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = PROJECT_DIR / "frontend"
ENV_FILE = Path(__file__).resolve().parent / ".env"

load_dotenv(ENV_FILE)

SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_PUBLISHABLE_KEY = os.getenv(
    "SUPABASE_PUBLISHABLE_KEY", ""
).strip()

app = Flask(
    __name__,
    static_folder=str(FRONTEND_DIR),
    static_url_path="/static",
)


@app.get("/")
def home():
    return redirect("/login")


@app.get("/login")
def login_page():
    return send_from_directory(FRONTEND_DIR, "login.html")


@app.get("/chat")
def chat_page():
    return send_from_directory(FRONTEND_DIR, "chat.html")


@app.get("/api/health")
def health():
    return jsonify({
        "app": "VICI CRYPT",
        "status": "running",
        "supabase_configured": bool(
            SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY
        ),
        "database_connected": False,
        "encryption_ready": True,
        "room_creation_ready": True,
    }), 200


@app.get("/api/auth/me")
def current_user():
    if not SUPABASE_URL or not SUPABASE_PUBLISHABLE_KEY:
        return jsonify({"error": "Supabase is not configured."}), 503

    auth_header = request.headers.get("Authorization", "")

    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Missing bearer access token."}), 401

    access_token = auth_header.removeprefix("Bearer ").strip()

    if not access_token:
        return jsonify({"error": "Missing bearer access token."}), 401

    try:
        response = requests.get(
            f"{SUPABASE_URL}/auth/v1/user",
            headers={
                "apikey": SUPABASE_PUBLISHABLE_KEY,
                "Authorization": f"Bearer {access_token}",
            },
            timeout=10,
        )
    except requests.RequestException:
        return jsonify({"error": "Unable to contact Supabase Auth."}), 502

    if response.status_code != 200:
        return jsonify({"error": "Invalid or expired access token."}), 401

    user_data = response.json()
    user_id = user_data.get("id")

    if not user_id:
        return jsonify({"error": "Supabase returned no user identity."}), 401

    return jsonify({
        "authenticated": True,
        "user_id": user_id,
    }), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
