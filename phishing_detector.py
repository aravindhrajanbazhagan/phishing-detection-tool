import re

def check_phishing(email_text):
    suspicious_keywords = ["urgent", "verify", "password", "login", "click here"]
    warnings = []

    for word in suspicious_keywords:
        if word in email_text.lower():
            warnings.append(f"Suspicious keyword found: {word}")

    links = re.findall(r'http[s]?://\S+', email_text)
    for link in links:
        if "http://" in link:
            warnings.append(f"Insecure link found: {link}")

    if email_text.isupper():
        warnings.append("Email is in ALL CAPS")

    if email_text.count("!") > 3:
        warnings.append("Too many exclamation marks")

    return warnings


email = input("Enter email content:\n")
result = check_phishing(email)

print("\n--- Analysis Result ---")

if result:
    print("⚠️ Suspicious Email Detected")
    for r in result:
        print("-", r)
else:
    print("✅ Email looks safe")