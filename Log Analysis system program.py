import re
from collections import Counter

# -------------------------------
# Log Analysis System
# -------------------------------

# Restriction: File size must be <= 100 MB
MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB in bytes


def check_file_size(file_path):
    """Ensure log file size does not exceed 100 MB."""
    import os
    size = os.path.getsize(file_path)
    if size > MAX_FILE_SIZE:
        raise ValueError("File size exceeds 100 MB limit!")
    return size


def parse_log_line(line):
    """
    Parse a log line and extract IP, URL, and response code.
    Assumes common log format: 
    127.0.0.1 - - [date] "GET /index.html HTTP/1.1" 200 2326
    """
    try:
        # Regex for IP, request method+URL, and response code
        pattern = r'(\d+\.\d+\.\d+\.\d+).*?"[A-Z]+\s+([^"]+)\s+HTTP.*?"\s+(\d{3})'
        match = re.search(pattern, line)
        if match:
            ip, url, code = match.groups()
            return ip, url, code
    except Exception:
        return None
    return None


def analyze_log(file_path):
    """Process the log file and return insights."""
    check_file_size(file_path)

    ip_counter = Counter()
    url_counter = Counter()
    code_counter = Counter()

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parsed = parse_log_line(line)
            if parsed:
                ip, url, code = parsed
                ip_counter[ip] += 1
                url_counter[url] += 1
                code_counter[code] += 1

    return ip_counter, url_counter, code_counter


def display_results(ip_counter, url_counter, code_counter, top_n=5):
    """Summarize and display top insights."""
    print("\n--- Log Analysis Report ---")
    print(f"Top {top_n} IP Addresses:")
    for ip, count in ip_counter.most_common(top_n):
        print(f"  {ip} -> {count} requests")

    print(f"\nTop {top_n} URLs:")
    for url, count in url_counter.most_common(top_n):
        print(f"  {url} -> {count} hits")

    print(f"\nResponse Codes Summary:")
    for code, count in code_counter.most_common():
        print(f"  {code} -> {count} times")


# -------------------------------
# Run Example
# -------------------------------
if __name__ == "__main__":
    log_file = "server.log"  # <-- Replace with  log file path
    try:
        ip_counter, url_counter, code_counter = analyze_log(log_file)
        display_results(ip_counter, url_counter, code_counter)
    except Exception as e:
        print("Error:", e)