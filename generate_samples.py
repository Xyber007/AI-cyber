import os

def create_sample_logs():
    sample_dir = os.path.join(os.path.dirname(__file__), "sample_logs")
    os.makedirs(sample_dir, exist_ok=True)
    
    # 1. Windows Brute Force Log
    win_log = """Date: 2026-06-30T21:22:01
EventID: 4625
Account Name: administrator
Source Network Address: 198.51.100.25
Message: Failed logon attempt for user 'administrator' from IP 198.51.100.25
Description: Audit Failure

Date: 2026-06-30T21:22:05
EventID: 4625
Account Name: administrator
Source Network Address: 198.51.100.25
Message: Failed logon attempt for user 'administrator' from IP 198.51.100.25
Description: Audit Failure

Date: 2026-06-30T21:22:10
EventID: 4625
Account Name: administrator
Source Network Address: 198.51.100.25
Message: Failed logon attempt for user 'administrator' from IP 198.51.100.25
Description: Audit Failure

Date: 2026-06-30T21:22:15
EventID: 4625
Account Name: administrator
Source Network Address: 198.51.100.25
Message: Failed logon attempt for user 'administrator' from IP 198.51.100.25
Description: Audit Failure

Date: 2026-06-30T21:22:20
EventID: 4624
Account Name: administrator
Source Network Address: 198.51.100.25
Message: Successful logon for user 'administrator' from IP 198.51.100.25
Description: Audit Success
"""
    with open(os.path.join(sample_dir, "windows_brute_force.txt"), "w") as f:
        f.write(win_log)
        
    # 2. Linux Syslog SSH attacks
    linux_log = """Jun 30 21:22:01 secure-host sshd[1204]: Failed password for invalid user admin from 203.0.113.52 port 49120 ssh2
Jun 30 21:22:02 secure-host sshd[1204]: Failed password for invalid user admin1 from 203.0.113.52 port 49122 ssh2
Jun 30 21:22:03 secure-host sshd[1204]: Failed password for invalid user support from 203.0.113.52 port 49124 ssh2
Jun 30 21:22:04 secure-host sshd[1204]: Failed password for root from 203.0.113.52 port 49126 ssh2
Jun 30 21:22:05 secure-host sshd[1204]: Accepted password for root from 203.0.113.52 port 49128 ssh2
"""
    with open(os.path.join(sample_dir, "linux_ssh_brute_force.log"), "w") as f:
        f.write(linux_log)

    # 3. Firewall Scan Log
    fw_log = ""
    for port in range(20, 100):
        fw_log += f"date=2026-06-30 time=21:22:{port:02d} action=deny srcip=198.51.100.5 dstip=10.0.0.10 sport=54321 dport={port} proto=6 msg=\"Blocked inbound scan\"\n"
    with open(os.path.join(sample_dir, "firewall_port_scan.log"), "w") as f:
        f.write(fw_log)
        
    # 4. Network DDoS CSV
    csv_log = "Timestamp,Source,Destination,Protocol,Length,Info\n"
    for i in range(150):
        csv_log += f"1719772951.10{i:03d},185.190.140.2,10.0.0.8,TCP,1450,SYN Flood attack packet\n"
    with open(os.path.join(sample_dir, "network_ddos.csv"), "w") as f:
        f.write(csv_log)

    # 5. IDS SQL Injection alert
    ids_log = """06/30-21:22:31.120341  [**] [1:2001928:2] ET WEB_SPECIFIC_APPS SQL Injection Attempt [**] [Classification: Web Application Attack] [Priority: 1] {TCP} 198.51.100.42:52134 -> 10.0.0.4:80
06/30-21:22:32.410341  [**] [1:2001928:2] ET WEB_SPECIFIC_APPS SQL Injection Attempt [**] [Classification: Web Application Attack] [Priority: 1] {TCP} 198.51.100.42:52135 -> 10.0.0.4:80
"""
    with open(os.path.join(sample_dir, "ids_sql_injection.log"), "w") as f:
        f.write(ids_log)

    print(f"Created sample logs in {sample_dir}")

if __name__ == "__main__":
    create_sample_logs()
