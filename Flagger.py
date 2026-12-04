import base64
import codecs
import urllib.parse
import html
import re

def full_length_decoder(encoded_text):
    print(f"\n--- Full Length Decoding Results ---\n")
    results = {}
    
    # 1. Base64
    try:
        padded = encoded_text + '=' * (-len(encoded_text) % 4)
        results["Base64"] = base64.b64decode(padded).decode('utf-8', errors='ignore')
    except Exception: pass
        
    # 2. Base32
    try:
        padded = encoded_text + '=' * (-len(encoded_text) % 8)
        results["Base32"] = base64.b32decode(padded).decode('utf-8', errors='ignore')
    except Exception: pass
        
    # 3. Hexadecimal
    try:
        results["Hex"] = bytes.fromhex(encoded_text).decode('utf-8', errors='ignore')
    except Exception: pass
        
    # 4. ROT13
    try:
        results["ROT13"] = codecs.encode(encoded_text, 'rot_13')
    except Exception: pass
        
    # 5. URL Decode
    try:
        results["URL Decode"] = urllib.parse.unquote(encoded_text)
    except Exception: pass
        
    # 6. HTML Entity Decode
    try:
        results["HTML Unescape"] = html.unescape(encoded_text)
    except Exception: pass
        
    # 7. Reverse String
    results["Reverse"] = encoded_text[::-1]

    # --- FLAG HUNTER LOGIC ---
    flag_found = False
    
    for method, decoded_text in results.items():
        # Scans for flag formats
        match = re.search(r'([a-zA-Z0-9_]*)\{([^}]+)\}', decoded_text)
        
        if match:
            flag_content = match.group(2) 
            print(f"[+] SUCCESS via {method}!")
            print(f'---> print("flag{{{flag_content}}}");\n')
            flag_found = True
        else:
            # Output is NO LONGER truncated! The entire decoded string will print.
            print(f"[-] {method}:\n{decoded_text}\n")
            
    if not flag_found:
        print("[!] No valid flag detected in this layer.")
    print("------------------------")

if __name__ == "__main__":
    while True:
        user_input = input("\nEnter string to decode (or 'exit' to quit): ")
        if user_input.lower() == 'exit':
            break
        full_length_decoder(user_input.strip())