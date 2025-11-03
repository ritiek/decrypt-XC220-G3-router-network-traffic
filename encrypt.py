#!/usr/bin/env python3
"""
TP-Link Encryption Tool
Encrypt plaintext data using keys from keys.txt
"""
import base64
import subprocess
import tempfile
import os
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

def encrypt_data(plaintext, key, iv):
    """Encrypt plaintext data and return base64"""
    try:
        # Convert key and IV to hex
        key_hex = key.encode('utf-8').hex()
        iv_hex = iv.encode('utf-8').hex()
        
        # Create temporary file
        with tempfile.NamedTemporaryFile(delete=False) as temp_file:
            temp_file.write(plaintext.encode('utf-8'))
            temp_file_path = temp_file.name
        
        try:
            # Try encryption with OpenSSL
            cmd = [
                'openssl', 'aes-128-cbc', '-e',
                '-K', key_hex,
                '-iv', iv_hex,
                '-in', temp_file_path
            ]
            
            result = subprocess.run(cmd, capture_output=True)
            
            if result.returncode == 0:
                # Return base64 encoded result
                return base64.b64encode(result.stdout).decode('utf-8')
            else:
                return f"OpenSSL error: {result.stderr.decode()}"
                
        finally:
            os.unlink(temp_file_path)
            
    except Exception as e:
        return f"Error: {str(e)}"

def main():
    # Load keys
    keys = load_keys_from_file()
    key = keys['key']
    iv = keys['iv']
    
    if len(sys.argv) > 1:
        plaintext = sys.argv[1]
    else:
        # Read from stdin
        plaintext = sys.stdin.read()
    
    if not plaintext:
        print("Usage: python3 encrypt.py '<plaintext>' or echo 'data' | python3 encrypt.py", file=sys.stderr)
        return
    
    encrypted = encrypt_data(plaintext, key, iv)
    if encrypted.startswith("Error") or encrypted.startswith("OpenSSL"):
        print(f"Encryption failed: {encrypted}", file=sys.stderr)
    else:
        print(encrypted)

if __name__ == "__main__":
    main()
