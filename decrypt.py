#!/usr/bin/env python3
"""
TP-Link Decryption Tool
Decrypt base64 encrypted data using keys from keys.txt
"""
import base64
import subprocess
import tempfile
import os
import json
import re
import sys

def load_keys_from_file():
    """Load encryption keys from keys.txt file"""
    keys = {}
    try:
        with open('keys.txt', 'r') as f:
            for line in f:
                line = line.strip()
                if line.startswith('encryptorAES\t'):
                    aes_data = line.split('\t')[1]
                    keys['key'] = aes_data.split('key=')[1].split('&')[0]
                    keys['iv'] = aes_data.split('iv=')[1]
                elif line.startswith('encryptorHash\t'):
                    keys['hash'] = line.split('\t')[1]
                elif line.startswith('encryptorSeq\t'):
                    keys['seq'] = line.split('\t')[1]
                elif line.startswith('encryptorRsa\t'):
                    keys['rsa'] = line.split('\t')[1]
        return keys
    except Exception as e:
        print(f"Failed to load keys from keys.txt: {e}")
        sys.exit(1)

def decrypt_data(encrypted_b64, key, iv):
    """Decrypt base64 encrypted data"""
    try:
        # Decode base64
        encrypted_data = base64.b64decode(encrypted_b64)
        
        # Convert key and IV to hex
        key_hex = key.encode('utf-8').hex()
        iv_hex = iv.encode('utf-8').hex()
        
        # Create temporary file
        with tempfile.NamedTemporaryFile(delete=False) as temp_file:
            temp_file.write(encrypted_data)
            temp_file_path = temp_file.name
        
        try:
            # Try decryption with OpenSSL
            cmd = [
                'openssl', 'aes-128-cbc', '-d',
                '-K', key_hex,
                '-iv', iv_hex,
                '-in', temp_file_path
            ]
            
            result = subprocess.run(cmd, capture_output=True)
            
            if result.returncode == 0:
                decrypted = result.stdout
                try:
                    decoded = decrypted.decode('utf-8')
                    # Remove PKCS7 padding properly
                    if decoded:
                        padding_length = ord(decoded[-1])
                        if padding_length <= 16 and padding_length > 0:
                            if decoded[-padding_length:] == chr(padding_length) * padding_length:
                                decoded = decoded[:-padding_length]
                    return decoded
                except UnicodeDecodeError:
                    return decrypted.decode('utf-8', errors='replace')
            else:
                return f"OpenSSL error: {result.stderr.decode()}"
                
        finally:
            os.unlink(temp_file_path)
            
    except Exception as e:
        return f"Error: {str(e)}"

def format_json_output(data):
    """Try to extract and return JSON without formatting"""
    try:
        # Try to find and parse JSON
        json_pattern = r'\{.*\}'
        matches = re.findall(json_pattern, data, re.DOTALL)
        
        if matches:
            for match in matches:
                try:
                    parsed = json.loads(match)
                    return json.dumps(parsed)  # No formatting
                except json.JSONDecodeError:
                    pass
        return data
    except:
        return data

def main():
    # Load keys
    keys = load_keys_from_file()
    key = keys['key']
    iv = keys['iv']
    
    if len(sys.argv) > 1:
        encrypted_data = sys.argv[1].strip()
    else:
        # Read from stdin
        encrypted_data = sys.stdin.read().strip()
    
    if not encrypted_data:
        print("Usage: python3 decrypt.py <base64_encrypted> or echo 'data' | python3 decrypt.py", file=sys.stderr)
        return
    
    decrypted = decrypt_data(encrypted_data, key, iv)
    if decrypted.startswith("Error") or decrypted.startswith("OpenSSL"):
        print(f"Decryption failed: {decrypted}", file=sys.stderr)
    else:
        formatted = format_json_output(decrypted)
        print(formatted)

if __name__ == "__main__":
    main()
