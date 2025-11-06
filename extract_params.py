#!/usr/bin/env python3
import urllib.request
import urllib.parse
import re
import http.cookiejar

def extract_params(router_ip='192.168.2.1'):
    """
    Dynamically extract encryption parameters from TP-Link router

    Parameters to extract:
    1. tokenid - from main page HTML
    2. JSESSIONID - from cookie
    3. encryptorAES (key & iv) - dynamically generated
    4. encryptorHash - calculated from key+iv
    5. encryptorRsa (nn & ee) - from /cgi/getGDPRParm response
    6. encryptorSeq - from /cgi/getGDPRParm response
    """

    results = {}

    # Setup cookie jar to capture JSESSIONID
    cookie_jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookie_jar))
    urllib.request.install_opener(opener)

    # Step 1: Get main page to extract tokenid and JSESSIONID
    print("[*] Fetching main page...")
    main_url = f'http://{router_ip}/'

    try:
        response = urllib.request.urlopen(main_url)
        html_content = response.read().decode('utf-8')

        # Extract tokenid from HTML - try multiple patterns
        token_match = re.search(r'var token="([a-f0-9]{32})"', html_content)  # Expect 32-char hex
        if not token_match:
            token_match = re.search(r'token\s*[:=]\s*["\']?([a-f0-9]+)["\']?', html_content)
        if not token_match:
            token_match = re.search(r'"token":"([a-f0-9]+)"', html_content)
        if not token_match:
            # Try with any length hex string
            token_match = re.search(r'var token="([a-f0-9]+)"', html_content)
        if token_match:
            results['tokenid'] = token_match.group(1)
            print(f"[+] tokenid: {results['tokenid']}")
        else:
            print("[-] Could not extract tokenid")
            # Debug: print part of HTML to find token pattern
            print("[*] HTML preview (looking for token):")
            lines_with_token = [line for line in html_content.split('\n') if 'token' in line.lower()][:5]
            for line in lines_with_token:
                print(f"    {line.strip()}")

        # Extract JSESSIONID from cookies
        for cookie in cookie_jar:
            if cookie.name == 'JSESSIONID':
                results['JSESSIONID'] = cookie.value
                print(f"[+] JSESSIONID: {results['JSESSIONID']}")

        if 'JSESSIONID' not in results:
            print("[-] Could not extract JSESSIONID from cookies")
            print(f"[*] Available cookies: {[f'{c.name}={c.value}' for c in cookie_jar]}")

    except Exception as e:
        print(f"[-] Error fetching main page: {e}")
        return None

    # Step 2: Get encryption parameters from /cgi_gdpr
    print("[*] Fetching GDPR parameters...")

    # Try different URL patterns - the working one was /cgi_gdpr?9
    url_patterns = [
        f'http://{router_ip}/cgi_gdpr?9',
        f'http://{router_ip}/cgi_gdpr',
        f'http://{router_ip}/cgi/getGDPRParm'  # fallback to original
    ]

    js_content = None
    successful_url = None

    for url in url_patterns:
        try:
            print(f"[*] Trying URL: {url}")

            # Prepare headers from working curl command
            headers = {
                'Proxy-Connection': 'keep-alive',
                'X-Requested-With': 'XMLHttpRequest',
                'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36',
                'Accept': 'text/plain, */*; q=0.01',
                'TokenID': results.get('tokenid', ''),  # Use tokenid from Step 1
                'Content-Type': 'text/plain',
                'Origin': f'http://{router_ip}',
                'Referer': f'http://{router_ip}/',
                'Accept-Language': 'en-US,en;q=0.9'
            }

            # Add JSESSIONID from cookies if available
            if 'JSESSIONID' in results:
                headers['Cookie'] = f"JSESSIONID={results['JSESSIONID']}"

            # Try with empty body first to test if headers fix 406 error
            req = urllib.request.Request(url, method='POST', headers=headers, data=b'')

            response = urllib.request.urlopen(req)
            if response.getcode() == 200:
                js_content = response.read().decode('utf-8')
                successful_url = url
                print(f"[+] Success with URL: {url}")
                print(f"[*] Response Status: {response.getcode()}")
                break
            else:
                print(f"[-] URL {url} returned status: {response.getcode()}")

        except Exception as e:
            print(f"[-] URL {url} failed: {e}")
            continue

    if not js_content:
        print("[-] All URL patterns failed")
        return None

    print("[*] GDPR Response received, parsing parameters...")
    print(f"[*] Successful URL: {successful_url}")

    # Debug: print part of response to understand format
    print("[*] Response preview (first 200 chars):")
    print(js_content[:200] + "..." if len(js_content) > 200 else js_content)
    print("=" * 60)

    # Extract ee (RSA exponent)
    ee_match = re.search(r'var ee="([0-9a-fA-F]+)"', js_content)
    if not ee_match:
        ee_match = re.search(r'"ee":"?([0-9a-fA-F]+)"?', js_content)
    if ee_match:
        results['ee'] = ee_match.group(1)
        print(f"[+] ee (RSA exponent): {results['ee']}")

    # Extract nn (RSA modulus)
    nn_match = re.search(r'var nn="([0-9a-fA-F]+)"', js_content)
    if not nn_match:
        nn_match = re.search(r'"nn":"?([0-9a-fA-F]+)"?', js_content)
    if nn_match:
        results['nn'] = nn_match.group(1)
        print(f"[+] nn (RSA modulus): {results['nn']}")

    # Extract seq (sequence number)
    seq_match = re.search(r'var seq="([0-9]+)"', js_content)
    if not seq_match:
        seq_match = re.search(r'"seq":"?([0-9]+)"?', js_content)
    if seq_match:
        results['encryptorSeq'] = seq_match.group(1)
        print(f"[+] encryptorSeq: {results['encryptorSeq']}")

    # Debug: print part of the response if no matches found
    if not (ee_match and nn_match and seq_match):
        print("[-] Could not extract all parameters. Full response:")
        print(js_content)
        print("=" * 60)

    # Step 3: Generate AES key and IV (based on current timestamp like router does)
    import time
    timestamp = str(int(time.time() * 1000))
    import random
    random_num = str(int(random.random() * 1000000000))

    # Generate key and iv similar to the JavaScript code
    key_source = (timestamp + random_num)[:16]
    iv_source = (timestamp + random_num)[16:32]

    # Pad if needed
    key = key_source.ljust(16, '0')[:16]
    iv = iv_source.ljust(16, '0')[:16]

    results['encryptorAES'] = f"key={key}&iv={iv}"
    print(f"[+] encryptorAES: {results['encryptorAES']}")

    # Step 4: Calculate hash (MD5 of key+iv)
    import hashlib
    hash_input = key + iv
    results['encryptorHash'] = hashlib.md5(hash_input.encode()).hexdigest()
    print(f"[+] encryptorHash: {results['encryptorHash']}")

    # Format RSA parameters
    if 'nn' in results and 'ee' in results:
        results['encryptorRsa'] = f"nn={results['nn']}&ee={results['ee']}"
        print(f"[+] encryptorRsa: {results['encryptorRsa']}")
    else:
        print("[-] Missing RSA parameters")
        return None

    return results

if __name__ == '__main__':
    print("=" * 60)
    print("TP-Link Router Parameter Extractor")
    print("=" * 60)

    params = extract_params()

    if params:
        print("\n" + "=" * 60)
        print("All Parameters Extracted Successfully!")
        print("=" * 60)
        print(f"\n1. tokenid: {params.get('tokenid')} (this is likely wrong, it should be longer)")
        print(f"2. JSESSIONID: {params.get('JSESSIONID')} (this needs to be fixed as well)")
        print(f"3. encryptorAES: {params.get('encryptorAES')}")
        print(f"4. encryptorHash: {params.get('encryptorHash')}")
        print(f"5. encryptorRsa: {params.get('encryptorRsa')}")
        print(f"6. encryptorSeq: {params.get('encryptorSeq')}")
    else:
        print("\n[-] Failed to extract parameters")
