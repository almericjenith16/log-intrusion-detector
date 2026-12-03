from datetime import datetime

print("=== Log Analyzer with Time-Based Auto-Alert ===")

failed_attempts = {}
success_attempts = {}

TIME_WINDOW_SECONDS = 60   # 1 minute
ALERT_THRESHOLD = 3        # 3 failed attempts

with open("login_logs.txt", "r") as file:
    for line in file:
        date, time, user, ip, status = line.strip().split()
        timestamp = datetime.strptime(date + " " + time, "%Y-%m-%d %H:%M:%S")

        key = (user, ip)

        if status == "FAILED":
            failed_attempts.setdefault(key, []).append(timestamp)

        elif status == "SUCCESS":
            success_attempts[key] = success_attempts.get(key, 0) + 1

# Show successful logins
print("\n✅ Successful Login Attempts:")
if success_attempts:
    for (user, ip), count in success_attempts.items():
        print(f"✔ User: {user}, IP: {ip}, Count: {count}")
else:
    print("No successful logins found.")

# Time-based brute-force detection
print("\n🚨 Time-Based Attack Alerts:")
alert_found = False

for (user, ip), times in failed_attempts.items():
    times.sort()
    for i in range(len(times)):
        window = times[i:i + ALERT_THRESHOLD]
        if len(window) == ALERT_THRESHOLD:
            delta = (window[-1] - window[0]).seconds
            if delta <= TIME_WINDOW_SECONDS:
                print(
                    f"🚨 ALERT! User: {user}, IP: {ip}, "
                    f"{ALERT_THRESHOLD} failures within {delta} seconds"
                )
                alert_found = True
                break

if not alert_found:
    print("No time-based attacks detected.")

print("\nAnalysis completed.")
