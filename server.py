import os
import math
import struct
import requests
import tempfile
from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from security_engine import AcceleratedSecurityEngine

app = Flask(__name__, static_folder='.', static_url_path='')
CORS(app)

# Initialize Hardware-Accelerated Engine
engine = AcceleratedSecurityEngine()

def calculate_entropy(password: str) -> float:
    if not password:
        return 0.0
    char_freq = {}
    for char in password:
        char_freq[char] = char_freq.get(char, 0) + 1
    entropy = 0.0
    for freq in char_freq.values():
        p = freq / len(password)
        entropy -= p * math.log2(p)
    return entropy * len(password)

@app.route("/entropy", methods=["POST"])
def entropy():
    data = request.json
    password = data.get("password", "")
    ent = calculate_entropy(password)
    if ent < 20: strength = "Weak"
    elif ent < 40: strength = "Moderate"
    elif ent < 60: strength = "Strong"
    else: strength = "Very Strong"
    return jsonify({"entropy": round(ent, 2), "strength": strength})

def encrypt_stream(f_in, password_str, original_filename):
    """
    Handles streaming encryption using the Hardware Engine with 1MB Buffer.
    This fixes the "PC Stuck" error by processing data in chunks.
    """
    temp_path = os.path.join(tempfile.gettempdir(), "dpis_temp_enc.bin")
    
    # 1. Accelerated Key Derivation
    key = engine.derive_key(password_str)
    
    with open(temp_path, "wb") as f_out:
        # Placeholder for metadata header
        fname_bytes = original_filename.encode('utf-8')
        f_out.write(struct.pack('H', len(fname_bytes)))
        f_out.write(fname_bytes)
        
        # We need to write nonce and encrypted data, then tag at the end
        # To do this correctly in a stream, we reserve space for the nonce
        nonce_placeholder = b'\x00' * 16
        f_out.write(nonce_placeholder)
        
        # 2. Hardware Accelerated Streaming
        nonce, tag = engine.encrypt_file_pointer(f_in, f_out, key)
        
        # Now go back and write the actual nonce in the reserved space
        # (This is more efficient for streaming large files)
        f_out.seek(2 + len(fname_bytes))
        f_out.write(nonce)
        
        # Finally, append the authentication tag at the very end
        f_out.seek(0, 2) # Go to end
        f_out.write(tag)
        
    return temp_path

def decrypt_stream(file_path, password_str):
    """
    Handles streaming decryption using the Hardware Engine with 1MB Buffer.
    """
    temp_path = os.path.join(tempfile.gettempdir(), "dpis_temp_dec.bin")
    file_size = os.path.getsize(file_path)
    
    # 1. Accelerated Key Derivation
    key = engine.derive_key(password_str)
    
    with open(file_path, "rb") as f_in:
        name_len_data = f_in.read(2)
        if len(name_len_data) < 2:
            raise ValueError("Corrupt file: cannot read metadata header.")
            
        name_len = struct.unpack('H', name_len_data)[0]
        original_filename = f_in.read(name_len).decode('utf-8')
        nonce = f_in.read(16)
        
        # Data size = total size - metadata - nonce - tag (16 bytes)
        data_size = file_size - 2 - name_len - 16 - 16 
        if data_size < 0:
            raise ValueError("Corrupt file: cipher data is missing.")
            
        with open(temp_path, "wb") as f_out:
            # 2. Hardware Accelerated Streaming Decryption & Verification
            # We read the tag from the end of the file first
            f_in.seek(file_size - 16)
            tag = f_in.read(16)
            
            # Reset pointer to start of cipher data
            f_in.seek(2 + name_len + 16)
            
            engine.decrypt_file_pointer(f_in, f_out, key, nonce, tag, data_size)
            
    return temp_path, original_filename

@app.route("/upload_to_ipfs", methods=["POST"])
def upload_to_ipfs():
    try:
        if 'file' not in request.files:
            return jsonify({"error": "No file part"}), 400
            
        file = request.files['file']
        password = request.form.get('password')
        jwt = request.form.get('jwt')
        
        if not password or not jwt:
            return jsonify({"error": "Password and Pinata JWT are required."}), 400

        temp_enc = encrypt_stream(file.stream, password, file.filename)
        
        url = "https://api.pinata.cloud/pinning/pinFileToIPFS"
        headers = {"Authorization": f"Bearer {jwt}"}
        
        with open(temp_enc, "rb") as f:
            files = {"file": (file.filename + ".enc", f)}
            resp = requests.post(url, headers=headers, files=files)
            
        if os.path.exists(temp_enc):
            os.remove(temp_enc)
            
        if resp.status_code != 200:
            return jsonify({"error": f"Pinata Upload Failed: {resp.text}"}), 500
            
        data = resp.json()
        cid = data.get("IpfsHash")
        
        view_link = f"https://gateway.pinata.cloud/ipfs/{cid}"
        return jsonify({"cid": cid, "link": view_link})

    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/fetch_from_ipfs", methods=["POST"])
def fetch_from_ipfs():
    try:
        cid = request.form.get("cid")
        password = request.form.get("password")
        
        if not cid or not password:
            return jsonify({"error": "CID and password required"}), 400
            
        url = f"https://gateway.pinata.cloud/ipfs/{cid}"
        
        temp_dl = os.path.join(tempfile.gettempdir(), "dpis_temp_dl.bin")
        with requests.get(url, stream=True) as r:
            if r.status_code != 200:
                return jsonify({"error": f"Failed downloading from IPFS Gateway."}), 500
            with open(temp_dl, "wb") as f:
                for chunk in r.iter_content(chunk_size=1024*1024):
                    f.write(chunk)
                    
        temp_dec, original_filename = decrypt_stream(temp_dl, password)
        
        if os.path.exists(temp_dl):
            os.remove(temp_dl)
            
        return send_file(temp_dec, as_attachment=True, download_name=original_filename)
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/status", methods=["GET"])
def status():
    return jsonify({
        "status": "online",
        "engine": engine.hardware_features
    })

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
