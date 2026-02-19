import socket 
import threading
import os
from colorama import Fore, Style, init

init(autoreset=True)
print_lock = threading.Lock()

# Define the file path (saves to your current folder, which is Desktop)
LOG_FILE = "scan_results.txt"

def get_service(port, protocol):
    try:
        return socket.getservbyport(port, protocol).upper()
    except:
        return "UNKNOWN"

def write_to_file(data):
    """Appends a line of text to the results file."""
    with open(LOG_FILE, "a") as f:
        f.write(data + "\n")

def scan_port(target, port):
    # TCP Scan
    t_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t_sock.settimeout(1.0)
    tcp_res = "OPEN" if t_sock.connect_ex((target, port)) == 0 else "CLOSED"
    t_sock.close()

    # UDP Scan logic
    udp_res = "CLOSED"
    u_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u_sock.settimeout(1.0)
    try:
        u_sock.sendto(b"HELLO", (target, port))
        u_sock.recvfrom(1024)
        udp_res = "OPEN"
    except:
        udp_res = "OPEN|FILTERED"
    u_sock.close()

    # If port is OPEN, print it AND save it
    if tcp_res == "OPEN" or "OPEN" in udp_res:
        tcp_svc = get_service(port, "tcp")
        result_line = f"Port {port:<5} | TCP: {tcp_res:<8} ({tcp_svc:<8}) | UDP: {udp_res}"
        
        with print_lock:
            print(Fore.GREEN + "[+] " + result_line)
            write_to_file(result_line)

def main():
    # Clear previous log file for a fresh start
    if os.path.exists(LOG_FILE):
        os.remove(LOG_FILE)
        
    print(Fore.CYAN + "--- Logging Scanner Active ---")
    target = input("Enter Target: ").strip()
    
    try:
        ip = socket.gethostbyname(target)
        header = f"Scan Report for {target} ({ip})\n" + "="*40
        write_to_file(header)
        
        print(f"Scanning... Results will be saved to {LOG_FILE}\n")
        
        threads = []
        for port in range(1, 1025):
            t = threading.Thread(target=scan_port, args=(ip, port))
            threads.append(t)
            t.start()
            
            if port % 100 == 0:
                for t in threads: t.join()
                threads = []

        print(Fore.YELLOW + f"\nScan Finished. Check {LOG_FILE} on your Desktop.")
        
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    main()