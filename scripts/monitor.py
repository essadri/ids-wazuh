
import smtplib
import time
import re
from email.message import EmailMessage

# --- CONFIGURATION ---
LOG_FILE = "/var/log/snort/alert"
EMAIL_USER = "cloudcloud121212@gmail.com"
EMAIL_PASS = "gttnpfnbjtnkhnzq"
TO_EMAIL = "cloudcloud121212@gmail.com"

# Regex to find content between the second ']' and the next '['
# This will capture: "Tentative Injection SQL Detectee" or "Brute Force SSH Detecte"
#MSG_PATTERN = re.compile(r'\]\s+(.*?)\s+\[\*\*\]')
MSG_PATTERN = re.compile(r'\]\s+\[\d+:\d+:\d+\]\s+(.*?)\s+\[\*\*\]')

def send_email(full_line, extracted_msg):
    msg = EmailMessage()
    msg.set_content(f"CRITICAL ATTACK DETECTED: {extracted_msg}\n\nFull Log Details:\n{full_line}")
    msg['Subject'] = f"ALERT: {extracted_msg}"
    msg['From'] = EMAIL_USER
    msg['To'] = TO_EMAIL

    try:
        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as smtp:
            smtp.login(EMAIL_USER, EMAIL_PASS)
            smtp.send_message(msg)
    except Exception as e:
        print(f"Failed to send email: {e}")

def monitor_log():
    print(f"Monitoring {LOG_FILE} for Priority 1 alerts...")
    with open(LOG_FILE, "r") as f:
        f.seek(0, 2) 
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            
            # Check for Priority 1
            if "[Priority: 1]" in line:
                # Dynamically extract the message
                match = MSG_PATTERN.search(line)
                alert_msg = match.group(1) if match else "Unknown Attack"
                
                print(f"Detected: {alert_msg} | Sending email...")
                send_email(line.strip(), alert_msg)

if __name__ == "__main__":
    monitor_log()

