from flask import Flask, render_template, request, send_file, flash, redirect, url_for
from PIL import Image
import numpy as np
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
import base64
import os
import io
import json

app = Flask(__name__)
app.secret_key = "supersecretkey"

# ---------------- Key Derivation ----------------
def derive_key(password: str, salt: bytes) -> Fernet:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=500_000,
        backend=default_backend()
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return Fernet(key)

# ---------------- Image Helpers ----------------
def image_to_array(img: Image.Image, size=(512,512)):
    img = img.convert("RGB")
    if max(img.size) > max(size):
        img.thumbnail(size)
    return np.array(img)

def array_to_image(arr):
    return Image.fromarray(arr)

# ---------------- Encrypt / Decrypt ----------------
def encrypt_image(arr: np.ndarray, password: str):
    # Generate random salt
    salt = os.urandom(16)
    fernet = derive_key(password, salt)
    cipher_bytes = fernet.encrypt(arr.tobytes())
    # Store metadata
    metadata = {
        "shape": arr.shape,
        "salt": base64.b64encode(salt).decode()
    }
    final_data = json.dumps(metadata).encode() + b"::" + cipher_bytes
    return final_data

def decrypt_image(enc_data: bytes, password: str):
    try:
        metadata_raw, cipher_bytes = enc_data.split(b"::", 1)
        metadata = json.loads(metadata_raw)
        shape = tuple(metadata["shape"])
        salt = base64.b64decode(metadata["salt"])
        fernet = derive_key(password, salt)
        raw_bytes = fernet.decrypt(cipher_bytes)
        arr = np.frombuffer(raw_bytes, dtype=np.uint8).reshape(shape)
        return array_to_image(arr)
    except Exception as e:
        raise ValueError("Decryption failed. Wrong password or corrupted file.") from e

# ---------------- Routes ----------------
@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        action = request.form.get("action")
        password = request.form.get("password")

        if not password:
            flash("Password is required!", "danger")
            return redirect(url_for("index"))

        uploaded_file = request.files.get("file")
        if not uploaded_file:
            flash("Please upload a file!", "danger")
            return redirect(url_for("index"))

        try:
            if action == "encrypt":
                img = Image.open(uploaded_file)
                arr = image_to_array(img)
                enc_data = encrypt_image(arr, password)

                return send_file(
                    io.BytesIO(enc_data),
                    download_name=f"{uploaded_file.filename}.enc",
                    as_attachment=True
                )

            elif action == "decrypt":
                enc_data = uploaded_file.read()
                restored_img = decrypt_image(enc_data, password)
                buf = io.BytesIO()
                restored_img.save(buf, format="JPEG")
                buf.seek(0)

                return send_file(
                    buf,
                    download_name=f"{uploaded_file.filename}_restored.jpg",
                    as_attachment=True
                )

        except Exception as e:
            flash(str(e), "danger")
            return redirect(url_for("index"))

    return render_template("index.html")
    

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8501, debug=True)
