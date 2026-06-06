import base64
import re
import sys

def extract_pdf_attachment(file_path):
    print(f"[*] Parsing file: {file_path}")
    try:
        with open(file_path, "r", errors="ignore") as f:
            content = f.read()
            
        # Regex to match potential large Base64 blocks
        base64_regex = r"(?:[A-Za-z0-9+/]{4}){20,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"
        matches = re.findall(base64_regex, content)
        
        if not matches:
            print("[-] No base64 block detected.")
            return

        # Find the longest base64 sequence (likely our PDF attachment)
        longest_match = max(matches, key=len)
        print(f"[+] Found Base64 block (Length: {len(longest_match)} chars)")

        # Decode the file
        decoded_data = base64.b64decode(longest_match)
        
        # Verify if the signature is PDF (%PDF-)
        if decoded_data.startswith(b"%PDF-"):
            output_name = "reconstructed_evidence.pdf"
            with open(output_name, "wb") as out_f:
                out_f.write(decoded_data)
            print(f"[+] Reconstructed successfully! Saved as '{output_name}'")
        else:
            print("[-] Warning: Decoded content does not match PDF signature.")
            
    except Exception as e:
        print(f"[-] Error: {str(e)}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 extractor.py <path_to_email_txt>")
    else:
        extract_pdf_attachment(sys.argv[1])
