
import os
import boto3
from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from botocore.exceptions import NoCredentialsError

# ------------------ Flask App ------------------
app = Flask(__name__)

#  Enable CORS for your frontend running at 127.0.0.1:5500
CORS(app, resources={r"/*": {"origins": "http://127.0.0.1:5500"}})

# ------------------ AWS Config ------------------

AWS_REGION = "us-east-1"
BUCKET_NAME = "cloud-backup-a38-b140"

s3_client = boto3.client(
    "s3",
    aws_access_key_id=AWS_ACCESS_KEY_ID,
    aws_secret_access_key=AWS_SECRET_ACCESS_KEY,
    region_name=AWS_REGION
)

# ------------------ Encryption Helpers ------------------
def generate_key_iv():
    key = os.urandom(32)  # AES-256
    iv = os.urandom(16)
    return key, iv

def encrypt_message(key, iv, data: bytes):
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    return encryptor.update(data) + encryptor.finalize()

def decrypt_message(key, iv, encrypted_data: bytes):
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    return decryptor.update(encrypted_data) + decryptor.finalize()

def upload_encrypted_file_to_s3(bucket, filename, encrypted_data, iv):
    s3_client.put_object(Bucket=bucket, Key=f"Encrypted/{filename}", Body=encrypted_data)
    s3_client.put_object(Bucket=bucket, Key=f"Encrypted/{filename}_iv", Body=iv)
    print(f" Uploaded {filename} and IV to S3")

def download_and_decrypt_file_from_s3(bucket, filename, key):
    encrypted_obj = s3_client.get_object(Bucket=bucket, Key=f"Encrypted/{filename}")
    iv_obj = s3_client.get_object(Bucket=bucket, Key=f"Encrypted/{filename}_iv")

    encrypted_data = encrypted_obj["Body"].read()
    iv = iv_obj["Body"].read()

    return decrypt_message(key, iv, encrypted_data)

# ------------------ In-Memory Key Store ------------------
file_keys = {}

# ------------------ Routes ------------------

@app.route("/upload", methods=["POST"])
def upload_file():
    if "file" not in request.files:
        return jsonify({"message": "No file uploaded"}), 400

    uploaded_file = request.files["file"]
    filename = uploaded_file.filename
    file_data = uploaded_file.read()

    key, iv = generate_key_iv()
    encrypted_data = encrypt_message(key, iv, file_data)

    try:
        upload_encrypted_file_to_s3(BUCKET_NAME, filename, encrypted_data, iv)
    except NoCredentialsError:
        return jsonify({"message": "AWS credentials not available"}), 500
    except Exception as e:
        return jsonify({"message": f"Upload failed: {str(e)}"}), 500

    file_keys[filename] = key
    return jsonify({"message": f" File '{filename}' uploaded securely!"})


@app.route('/list_files', methods=['GET'])
def list_files():
    """Lists all encrypted files stored in S3."""
    try:
        response = s3_client.list_objects_v2(
            Bucket=BUCKET_NAME,
            Prefix="Encrypted/"
        )

        # If folder is empty
        if 'Contents' not in response:
            return jsonify({"files": []})

        files = []
        for obj in response['Contents']:
            key = obj['Key']
            if key.endswith('_iv') or key == 'Encrypted/':
                continue
            files.append(os.path.basename(key))

        print(" Files in S3:", files)
        return jsonify({"files": files})

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({"message": str(e)}), 500


@app.route("/download/<filename>", methods=["GET"])
def download_file(filename):
    if filename not in file_keys:
        return jsonify({
            "message": " No key stored for this file (restart app or re-upload)."
        }), 400

    key = file_keys[filename]
    try:
        decrypted_data = download_and_decrypt_file_from_s3(BUCKET_NAME, filename, key)
    except Exception as e:
        return jsonify({"message": f"Error decrypting file: {str(e)}"}), 500

    temp_path = f"decrypted_{filename}"
    with open(temp_path, "wb") as f:
        f.write(decrypted_data)

    return send_file(temp_path, as_attachment=True)


@app.route("/")
def index():
    return send_file("index.html")


if __name__ == "__main__":
    app.run(debug=True)

