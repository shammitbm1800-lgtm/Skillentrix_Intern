import requests

API_KEY = "9b56aa96142712e73cff9a589e425cbc8466d48f637c9ec76a4db6e179971ca8642fe7e035737370"

url = "https://api.abuseipdb.com/api/v2/check"

headers = {
    "Accept": "application/json",
    "Key": API_KEY
}

with open("ip_list.txt", "r") as file:
    ip_addresses = file.readlines()

safe_count = 0
suspicious_count = 0
malicious_count = 0

with open("results.txt", "w") as result_file, \
     open("malicious_ips.txt", "w") as malicious_file:

    for ip in ip_addresses:
        ip = ip.strip()

        params = {
            "ipAddress": ip,
            "maxAgeInDays": 90
        }

        response = requests.get(url, headers=headers, params=params)
        data = response.json()["data"]

        score = data["abuseConfidenceScore"]

        if score == 0:
            status = "SAFE"
            safe_count += 1

        elif score < 50:
            status = "SUSPICIOUS"
            suspicious_count += 1

        else:
            status = "MALICIOUS"
            malicious_count += 1

        country = data["countryCode"]
        isp = data["isp"]

        output = (
            f"IP: {ip}\n"
            f"Score: {score}\n"
            f"Status: {status}\n"
            f"Country: {country}\n"
            f"ISP: {isp}\n"
            f"{'-'*30}\n"
        )

        print(output)
        result_file.write(output)

        if status == "MALICIOUS":
            malicious_file.write(ip + "\n")

with open("summary.txt", "w") as summary_file:
    summary_file.write("Threat Intelligence Summary\n\n")
    summary_file.write(f"Total IPs Checked: {len(ip_addresses)}\n")
    summary_file.write(f"Safe IPs: {safe_count}\n")
    summary_file.write(f"Suspicious IPs: {suspicious_count}\n")
    summary_file.write(f"Malicious IPs: {malicious_count}\n")

print("Results saved to results.txt")
print("Malicious IPs saved to malicious_ips.txt")
print("Summary saved to summary.txt")