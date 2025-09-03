import os
import base64
import hashlib
import hmac
from flask import Flask, request, jsonify
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding

# Simple API key system (for demo)
API_KEYS = {"demo-key-123"}  # Add more keys or use a database for production

app = Flask(__name__)

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1, backend=default_backend())
    return kdf.derive(password.encode())

def encrypt(message: str, password: str) -> dict:
    salt = os.urandom(16)
    key = derive_key(password, salt)
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(message.encode()) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    hmac_digest = hmac.new(key, ciphertext, hashlib.sha256).digest()
    return {
        "salt": base64.b64encode(salt).decode(),
        "iv": base64.b64encode(iv).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "hmac": base64.b64encode(hmac_digest).decode()
    }

def decrypt(enc: dict, password: str) -> str:
    salt = base64.b64decode(enc["salt"])
    iv = base64.b64decode(enc["iv"])
    ciphertext = base64.b64decode(enc["ciphertext"])
    expected_hmac = base64.b64decode(enc["hmac"])
    key = derive_key(password, salt)
    hmac_digest = hmac.new(key, ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(hmac_digest, expected_hmac):
        raise ValueError("HMAC verification failed. Wrong password or tampered data.")
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    data = unpadder.update(padded_data) + unpadder.finalize()
    return data.decode()

def check_api_key():
    key = request.headers.get("X-API-Key")
    if key not in API_KEYS:
        return False
    return True

@app.route("/encrypt", methods=["POST"])
def api_encrypt():
    if not check_api_key():
        return jsonify({"error": "Invalid API key"}), 401
    req = request.get_json()
    message = req.get("message")
    password = req.get("password")
    if not message or not password:
        return jsonify({"error": "Missing message or password"}), 400
    result = encrypt(message, password)
    return jsonify(result)

@app.route("/decrypt", methods=["POST"])
def api_decrypt():
    if not check_api_key():
        return jsonify({"error": "Invalid API key"}), 401
    req = request.get_json()
    password = req.get("password")
    for field in ["salt", "iv", "ciphertext", "hmac"]:
        if field not in req:
            return jsonify({"error": f"Missing field: {field}"}), 400
    try:
        decrypted = decrypt(req, password)
        return jsonify({"message": decrypted})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/", methods=["GET"])
def home():
    return """
    <h2>Psyches Encryption API</h2>
    <p>POST /encrypt with JSON: {"message": "...", "password": "..."}<br>
    POST /decrypt with JSON: {"salt": "...", "iv": "...", "ciphertext": "...", "hmac": "...", "password": "..."}<br>
    Header: X-API-Key: demo-key-123</p>
    """

if __name__ == "__main__":
    app.run(debug=True)