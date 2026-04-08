import json
import re

def load_threat_data():
    with open("threat_data.json", "r") as file:
        return json.load(file)

def classify_input(user_input):
    if not user_input:
        return "unknown"

    user_input = user_input.strip()

    ip_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    domain_pattern = r"^(?!:\/\/)([a-zA-Z0-9-_]+\.)+[a-zA-Z]{2,}$"
    url_pattern = r"^(http|https):\/\/[^\s/$.?#].[^\s]*$"
    hash_pattern = r"^[a-fA-F0-9]{32,64}$"

    if re.match(ip_pattern, user_input):
        return "ip"
    elif re.match(url_pattern, user_input):
        return "url"
    elif re.match(domain_pattern, user_input):
        return "domain"
    elif re.match(hash_pattern, user_input):
        return "hash"
    else:
        return "unknown"

def check_threat(user_input):
    user_input = user_input.strip()
    data = load_threat_data()
    input_type = classify_input(user_input)

    result = {
        "input": user_input,
        "type": input_type,
        "status": "Safe",
        "severity": "Low",
        "message": "No threat found in local intelligence database."
    }

    if input_type == "ip" and user_input in data.get("malicious_ips", []):
        result["status"] = "Malicious"
        result["severity"] = "High"
        result["message"] = "This IP address is listed in the threat database."

    elif input_type == "domain" and user_input in data.get("malicious_domains", []):
        result["status"] = "Malicious"
        result["severity"] = "High"
        result["message"] = "This domain is listed in the threat database."

    elif input_type == "url" and user_input in data.get("malicious_urls", []):
        result["status"] = "Malicious"
        result["severity"] = "High"
        result["message"] = "This URL is listed in the threat database."

    elif input_type == "hash" and user_input in data.get("malicious_hashes", []):
        result["status"] = "Malicious"
        result["severity"] = "High"
        result["message"] = "This file hash is listed in the threat database."

    elif input_type == "unknown":
        result["status"] = "Unknown"
        result["severity"] = "Medium"
        result["message"] = "Input type not recognized. Please enter a valid IP, domain, URL, or hash."

    return result