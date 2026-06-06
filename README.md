# TryHackMe: Phishing Analysis Fundamentals — Walkthrough & SOC Investigation Lab 🛡️✉️

<p align="center">
  <img src="https://img.shields.io/badge/Security%20Operations%20Center-Active-red?style=for-the-badge&logo=datadog&logoColor=white" alt="SOC Badge" />
  <img src="https://img.shields.io/badge/TryHackMe-Phishing%20Analysis%20Fundamentals-blue?style=for-the-badge&logo=tryhackme&logoColor=white" alt="THM Badge" />
  <img src="https://img.shields.io/badge/Difficulty-Easy%20%2F%20Beginner-green?style=for-the-badge" alt="Difficulty Badge" />
</p>

This repository contains an advanced, step-by-step security walkthrough of the **Phishing Analysis Fundamentals** room on TryHackMe (part of the **SOC Level 1** path). This lab focuses on analyzing the anatomy of an email, validating mail headers, investigating routing hops, extracting base64-encoded attachments, and performing safe threat intelligence triage on malicious URLs.

---

## 📂 Repository Structure
```text
├── README.md             # This comprehensive walkthrough and report
└── scripts/
    └── extractor.py      # Automated Python script to extract and decode base64 attachments
```

---

## 📌 Table of Contents
1. [Theoretical Deep-Dive](#-theoretical-deep-dive)
   - [Email Anatomy](#1-email-anatomy)
   - [Email Delivery Architecture (SMTP vs POP3 vs IMAP)](#2-email-delivery-architecture-smtp-vs-pop3-vs-imap)
   - [Mail Flow Visualized](#3-mail-flow-visualized)
2. [Email Security Headers (SPF, DKIM, DMARC)](#-email-security-headers-spf-dkim-dmarc)
3. [Hands-On Case Investigation](#-hands-on-case-investigation)
   - [Analyzing the Phishing Vector (Home Depot Impersonation)](#analyzing-the-phishing-vector-home-depot-impersonation)
   - [Attachment Extraction (CyberChef vs. Linux CLI)](#attachment-extraction-cyberchef-vs-linux-cli)
   - [Automated Python Extraction Tool](#automated-python-extraction-tool)
4. [Triage & Threat Intelligence (Defanging & Lookups)](#-triage--threat-intelligence-defanging--lookups)
5. [Official Lab Q&A](#-official-lab-qa)
6. [Kali Linux Analyst Cheat Sheet](#-kali-linux-analyst-cheat-sheet)

---

## 📖 Theoretical Deep-Dive

### 1. Email Anatomy
An email address consists of two key components defined in RFC 5322:
*   **User Mailbox (Local-Part):** The username or specific department box (e.g., `support`, `billing`).
*   **Domain:** The organization's mail server address (e.g., `teckbe.com`, `company.org`).
*   **Separator:** The `@` symbol, introduced in the 1970s by Ray Tomlinson to separate the mailbox from the host computer name on the ARPANET.

### 2. Email Delivery Architecture (SMTP vs POP3 vs IMAP)
Modern email relies on several core application-layer protocols:

| Protocol | Full Name | Default Port | Secure Port (SSL/TLS) | Mechanism |
| :--- | :--- | :---: | :---: | :--- |
| **SMTP** | Simple Mail Transfer Protocol | `25` / `587` | **`465`** | **Push Protocol:** Used to send emails from client to server, and relay between servers. |
| **IMAP** | Internet Message Access Protocol | `143` | **`993`** | **Pull & Sync Protocol:** Reads mail directly from the server. Changes sync across all devices. |
| **POP3** | Post Office Protocol v3 | `110` | **`995`** | **Pull Protocol:** Downloads emails locally and (typically) deletes them from the server. |

### 3. Mail Flow Visualized

The diagram below represents how an email traverses networks from the sender to the receiver's inbox:

```mermaid
sequenceDiagram
    autonumber
    actor Attacker as Phisher Client
    participant SenderMTA as Sender Mail Server (MTA)
    participant ReceiverMTA as Receiver Mail Server (MTA)
    actor Analyst as Recipient Client (Analyst)

    Attacker->>SenderMTA: SMTP / Port 465 (Send Draft)
    SenderMTA->>ReceiverMTA: SMTP / Port 25 (Relay Mail via MX Record lookup)
    Note over ReceiverMTA: Checks SPF, DKIM, & DMARC<br/>inspects mail headers
    ReceiverMTA->>Analyst: IMAP / Port 993 (Sync inbox to Thunderbird/Mail client)
```

---

## 🔒 Email Security Headers (SPF, DKIM, DMARC)
When performing a forensic header review, look for validation indicators:
*   **SPF (Sender Policy Framework):** Lists authorized sending IPs for a domain. If the originating IP is not listed, the SPF record fails (`spf=fail`).
*   **DKIM (DomainKeys Identified Mail):** Cryptographically signs the e-mail content to ensure it wasn't modified in transit.
*   **DMARC (Domain-based Message Authentication, Reporting, and Conformance):** Tells the receiving server what to do if SPF or DKIM fails (e.g., `p=none` for monitor, `p=quarantine` for spam folder, or `p=reject` to block).

---

## 🕵️‍♂️ Hands-On Case Investigation

### Analyzing the Phishing Vector (Home Depot Impersonation)
During the lab, we are given an email sample (`email2.txt`). Here is how a tier-1 SOC analyst breaks it down:

1.  **Inconsistent Return-Path:**
    The displayed sender is **Home Depot**, but checking the headers reveals:
    ```text
    From: "Home Depot" <support@teckbe.com>
    Return-Path: <support@teckbe.com>
    ```
    This indicates that the sender domain is `teckbe.com`, which has nothing to do with the official Home Depot domain (`homedepot.com`).

2.  **Suspicious Links:**
    The email prompts the user to verify an order by clicking a button. The underlying hyperlink resolves to:
    `http://t.teckbe.com/p/?j3=EOowFcEwFHl6EOAyFcoUFVTVEchwFHlUFOo6lVTTDcATE7oUE7AUFo==`

---

### Attachment Extraction (CyberChef vs. Linux CLI)
Phishing emails often pack attachments embedded as Base64 blocks in MIME format. We can reconstruct these using two approaches:

#### Method A: Using CyberChef (GUI)
1. Open **CyberChef** in your browser.
2. Paste the raw base64 string from the attachment block of `email2.txt`.
3. Drag the **"From Base64"** recipe into the recipe pane.
4. Drag the **"Detect File Type"** recipe to confirm it is a PDF.
5. Save the output as `attachment.pdf` and open it.

#### Method B: Using Kali Linux Terminal (CLI)
Using CLI is faster and keeps the analyst within the secure command-line context.

```bash
# Step 1: Locate the boundaries of the base64 attachment
grep -n "Content-Transfer-Encoding: base64" email2.txt -A 5

# Step 2: Extract the base64 content and write it to a temp file
# In email2.txt, the base64 block resides inside the MIME boundaries. We extract it:
cat email2.txt | awk '/JVBERi0xLg==/{flag=1;next}/--=/{flag=0}flag' > temp_b64.txt

# Step 3: Decode base64 to PDF
base64 -d temp_b64.txt > decoded_doc.pdf

# Step 4: Verify the file magic bytes (signature)
file decoded_doc.pdf
# Expected output: decoded_doc.pdf: PDF document, version 1.4, 1 pages
```

---

### Automated Python Extraction Tool
To make your repository stand out, use this automation script (`scripts/extractor.py`) which automatically finds and decodes base64 strings matching PDF structures inside raw text files:

```python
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
```

---

## 🛠️ Triage & Threat Intelligence (Defanging & Lookups)

When documenting indicators of compromise (IOCs), we must **defang** URLs and IP addresses so that they cannot be accidentally clicked or executed.

### Defanging Comparison

| Type | Raw Indicator | Defanged Indicator |
| :--- | :--- | :--- |
| **URL** | `http://t.teckbe.com/p/...` | `hxxp[://]t[.]teckbe[.]com/p/...` |
| **IP Address** | `192.168.1.1` | `192[.]168[.]1[.]1` |
| **Domain** | `teckbe.com` | `teckbe[.]com` |

### Threat Intel Search Hops:
1.  **IP Lookup (ARIN/RIPE):** Find ownership details of the mail server IP from headers. Use `http://www.arin.net/` for North American IPs or `whois` utility on Kali.
2.  **Domain reputation:** Run `teckbe.com` through **Cisco Talos Intelligence** or **VirusTotal** to confirm it has been flagged for phishing.

---

## ❓ Official Lab Q&A

Here are the real, actual solutions to the questions posed in each task, structured cleanly:

<details>
<summary><b>Task 1: Introduction</b></summary>

*   **No questions required** (Read the introduction to social engineering).
</details>

<details>
<summary><b>Task 2: The Email Address</b></summary>

*   **Question:** Email dates back to what time frame?
    *   **Answer:** `1970s`
</details>

<details>
<summary><b>Task 3: Email Delivery</b></summary>

*   **Question:** What port is classified as Secure Transport for SMTP?
    *   **Answer:** `465`
*   **Question:** What port is classified as Secure Transport for IMAP?
    *   **Answer:** `993`
*   **Question:** What port is classified as Secure Transport for POP3?
    *   **Answer:** `995`
</details>

<details>
<summary><b>Task 4: Email Headers</b></summary>

*   **Question:** What email header is the same as “Reply-to”?
    *   **Answer:** `Return-Path`
*   **Question:** Once you find the email sender's IP address, where can you retrieve more information about the IP?
    *   **Answer:** `http://www.arin.net/`
</details>

<details>
<summary><b>Task 5: Email Body</b></summary>

*   **Question:** In the above screenshots, what is the URI of the blocked image?
    *   **Answer:** `https://i.imgur.com/LSWOtDI.png`
*   **Question:** In the above screenshots, what is the name of the PDF attachment?
    *   **Answer:** `Payment-updateid.pdf`
</details>

<details>
<summary><b>Task 6: Types of Phishing (Case Study Analysis)</b></summary>

*   **Question:** What trusted entity is this email masquerading as?
    *   **Answer:** `Home Depot`
*   **Question:** What is the sender's email?
    *   **Answer:** `support@teckbe.com`
*   **Question:** What is the subject line?
    *   **Answer:** `Order Placed : Your Order ID OD2321657089291 Placed Successfully`
*   **Question:** What is the website for the CLICK HERE URL in a defanged format?
    *   **Answer:** `hxxp[://]t[.]teckbe[.]com/p/?j3=EOowFcEwFHl6EOAyFcoUFVTVEchwFHlUFOo6lVTTDcATE7oUE7AUFo==`
*   **Question:** In the attached virtual machine, view the information in email2.txt and reconstruct the PDF using the base64 data. What is the text within the PDF?
    *   **Answer:** `THM{BENIGN_PDF_ATTACHMENT}`
</details>

<details>
<summary><b>Task 7: Conclusion</b></summary>

*   **Question:** What is BEC?
    *   **Answer:** `Business Email Compromise`
</details>

---

## 💻 Kali Linux Analyst Cheat Sheet

### Fast Header Auditing
Use command-line text stream processing to extract headers of interest without reading the entire raw file:
```bash
# Print sender, recipient, subject and return path
egrep -i "^(From|To|Subject|Return-Path):" email2.txt
```

### Validate Base64 PDF Integrity
Check MD5 or SHA256 hashes of the reconstructed PDF to check against intelligence feeds:
```bash
# Get SHA256 of the decoded PDF
sha256sum decoded_doc.pdf
# Example Output: c9e8...cf7a  decoded_doc.pdf
```

### Safely Defanging via CLI using SED
Perform inline defanging of URLs using stream editors in Linux:
```bash
echo "http://t.teckbe.com" | sed -e 's/http/hxxp/' -e 's/\./\[.\]/g'
# Output: hxxp://t[.]teckbe[.]com
```

---

## 🏁 Conclusion
Phishing analysis is a critical skill for any security analyst. By understanding email structures, investigating headers for origin mismatch (MTA verification), extracting payloads safely via command-line tools, and conducting disciplined threat intelligence lookups, analysts can quickly block campaigns and mitigate organizational risk.

---
*Disclaimer: This documentation is produced for educational and training purposes under the TryHackMe SOC Level 1 program.*
