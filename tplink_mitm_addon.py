#!/usr/bin/env python3
"""
TP-Link Router Traffic Decryption Addon for mitmproxy
Simple hardcoded key decryptor - no real-time extraction

$ mitmdump -s tplink_mitm_addon.py
"""

import re
import json
import base64
import subprocess
import tempfile
import os
from urllib.parse import parse_qs

try:
    from mitmproxy import http, ctx
except ImportError:
    print("mitmproxy not installed. Install with: pip install mitmproxy")
    import sys
    sys.exit(1)


class TPLinkDecryptor:
    def __init__(self):
        # Load keys from file
        self.load_keys_from_file()
        
    def load_keys_from_file(self):
        """Load encryption keys from keys.txt file"""
        try:
            with open('keys.txt', 'r') as f:
                for line in f:
                    line = line.strip()
                    if line.startswith('encryptorAES\t'):
                        aes_data = line.split('\t')[1]
                        self.key = aes_data.split('key=')[1].split('&')[0]
                        self.iv = aes_data.split('iv=')[1]
                    elif line.startswith('encryptorHash\t'):
                        self.hash = line.split('\t')[1]
                    elif line.startswith('encryptorSeq\t'):
                        self.seq = line.split('\t')[1]
                    elif line.startswith('encryptorRsa\t'):
                        self.rsa = line.split('\t')[1]
        except Exception as e:
            ctx.log.error(f"Failed to load keys from keys.txt: {e}")
            # Fallback to hardcoded keys
            self.key = "1762107613852746"
            self.iv = "1762107613852367"
            self.hash = "920a85b8ac8095b49983f8489c1a4afb"
            self.seq = "584491451"
        
    def load(self, loader):
        """Called when addon is loaded"""
        ctx.log.info("=" * 60)
        ctx.log.info("🚀 TP-Link Decryption Addon Loaded")
        ctx.log.info(f"🔑 Using keys from keys.txt: key={self.key}, iv={self.iv}")
        ctx.log.info("=" * 60)
        
    def decrypt_aes(self, encrypted_b64):
        """Decrypt using OpenSSL subprocess"""
        try:
            # Clean up the base64 string
            encrypted_b64 = encrypted_b64.strip().replace(' ', '').replace('\n', '').replace('\r', '').replace('\t', '')
            
            try:
                encrypted_data = base64.b64decode(encrypted_b64)
            except Exception as e:
                ctx.log.error(f"Base64 decode error: {e}")
                return None
                
            key_hex = self.key.encode('utf-8').hex()
            iv_hex = self.iv.encode('utf-8').hex()
            
            with tempfile.NamedTemporaryFile(delete=False) as temp_file:
                temp_file.write(encrypted_data)
                temp_file_path = temp_file.name
            
            try:
                cmd = [
                    'openssl', 'aes-128-cbc', '-d',
                    '-K', key_hex,
                    '-iv', iv_hex,
                    '-in', temp_file_path
                ]
                
                result = subprocess.run(cmd, capture_output=True, timeout=5)
                
                if result.returncode == 0:
                    decrypted = result.stdout
                    
                    try:
                        decoded = decrypted.decode('utf-8')
                        # Remove PKCS7 padding properly
                        if decoded:
                            padding_length = ord(decoded[-1])
                            if padding_length <= 16 and padding_length > 0:
                                # Check if all padding bytes are correct
                                if decoded[-padding_length:] == chr(padding_length) * padding_length:
                                    decoded = decoded[:-padding_length]
                        return decoded
                    except UnicodeDecodeError:
                        return decrypted.decode('utf-8', errors='replace')
                else:
                    error_msg = result.stderr.decode('utf-8', errors='ignore')
                    ctx.log.error(f"OpenSSL error: {error_msg}")
                    return None
                    
            finally:
                try:
                    os.unlink(temp_file_path)
                except:
                    pass
                
        except Exception as e:
            ctx.log.error(f"Decryption error: {e}")
            return None
    
    def request(self, flow: http.HTTPFlow):
        """Intercept and decrypt requests"""
        try:
            # Check if this is a router request
            if not self.is_router_request(flow):
                return
            
            ctx.log.info("-" * 60)
            ctx.log.info(f"📤 REQUEST: {flow.request.method} {flow.request.pretty_url}")
            
            # Log all POST requests with details
            if flow.request.method == "POST":
                try:
                    # Try different ways to get content
                    content = None
                    if flow.request.text:
                        content = flow.request.text
                    elif flow.request.content:
                        content = flow.request.content.decode('utf-8', errors='ignore')
                    
                    if content:
                        ctx.log.info(f"📋 POST body length: {len(content)} bytes")
                        ctx.log.info(f"   Body preview: {content[:150]}...")
                        
                        # Check for encrypted data
                        if "data=" in content or "sign=" in content:
                            # Manual extraction to avoid parse_qs truncation issues
                            sign = None
                            encrypted_data = None
                            
                            # Extract sign
                            sign_start = content.find('sign=')
                            if sign_start != -1:
                                sign_end = content.find('\n', sign_start)
                                if sign_end == -1:
                                    sign_end = content.find('?', sign_start)
                                if sign_end == -1:
                                    sign_end = len(content)
                                sign = content[sign_start + 5:sign_end].strip()
                                ctx.log.info(f"📝 RSA Signature found: {sign[:64]}...")
                            
                            # Extract data
                            data_start = content.find('data=')
                            if data_start != -1:
                                data_end = content.find('\n', data_start)
                                if data_end == -1:
                                    data_end = len(content)
                                encrypted_data = content[data_start + 5:data_end].strip()
                                ctx.log.info(f"🔒 ENCRYPTED REQUEST DATA ({len(encrypted_data)} chars)")
                                ctx.log.info(f"   Data: {encrypted_data[:100]}...")
                                
                                decrypted = self.decrypt_aes(encrypted_data)
                                if decrypted:
                                    ctx.log.info("✅ DECRYPTED REQUEST:")
                                    try:
                                        json_data = json.loads(decrypted)
                                        formatted = json.dumps(json_data, indent=2)
                                        for line in formatted.split('\n'):
                                            ctx.log.info(f"   {line}")
                                    except:
                                        ctx.log.info(f"   {decrypted}")
                                else:
                                    ctx.log.warn("❌ Failed to decrypt request")
                        else:
                            ctx.log.info("   ℹ️  No encrypted data found in POST body")
                    else:
                        ctx.log.info("   ℹ️  Empty POST body")
                        
                except Exception as e:
                    ctx.log.error(f"   Error processing POST body: {e}")
            
        except Exception as e:
            ctx.log.error(f"Request handler error: {e}")
    
    def response(self, flow: http.HTTPFlow):
        """Intercept and decrypt responses"""
        try:
            if not self.is_router_request(flow):
                return
            
            ctx.log.info(f"📥 RESPONSE: {flow.response.status_code} for {flow.request.pretty_url}")
            
            # Try to decrypt response body
            try:
                response_text = flow.response.get_text()
            except (ValueError, UnicodeDecodeError):
                # Skip binary files (images, etc.)
                return
            
            if not response_text:
                return
            
            response_text = response_text.strip()
            
            # Check if response is JSON already (not encrypted)
            if response_text.startswith('{') or response_text.startswith('['):
                try:
                    json_data = json.loads(response_text)
                    ctx.log.info("   JSON Response (plaintext):")
                    formatted = json.dumps(json_data, indent=2)
                    for line in formatted.split('\n')[:20]:
                        ctx.log.info(f"   {line}")
                    return
                except:
                    pass
            
            # Check if it looks like base64 encrypted data
            if len(response_text) > 50 and re.match(r'^[A-Za-z0-9+/=\n\r]+$', response_text):
                ctx.log.info(f"   ENCRYPTED RESPONSE ({len(response_text)} chars)")
                ctx.log.info(f"   Data: {response_text[:100]}...")
                
                decrypted = self.decrypt_aes(response_text)
                if decrypted:
                    ctx.log.info("   DECRYPTED RESPONSE:")
                    try:
                        json_data = json.loads(decrypted)
                        formatted = json.dumps(json_data, indent=2)
                        for line in formatted.split('\n'):
                            ctx.log.info(f"   {line}")
                    except:
                        ctx.log.info(f"   {decrypted}")
                else:
                    ctx.log.warn("❌ Failed to decrypt response")
                        
        except Exception as e:
            ctx.log.error(f"Response handler error: {e}")
    
    def is_router_request(self, flow: http.HTTPFlow):
        """Check if this request is to the TP-Link router"""
        host = flow.request.pretty_host
        
        # Common TP-Link router addresses
        router_patterns = [
            r'192\.168\.',
            r'10\.0\.',
            r'172\.16\.',
            r'tplinkwifi\.net',
            r'tplogin\.cn',
        ]
        
        for pattern in router_patterns:
            if re.search(pattern, host):
                return True
        
        return False


# Create addon instance
addons = [TPLinkDecryptor()]
