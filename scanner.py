import socket
import requests
from datetime import datetime
import os
import json
from rich.console import Console

console = Console()


COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 8080]


SECURITY_HEADERS = [
	"Content-Security-Policy",
	"X-Frame-Options",
	"Strict-Transport-Security",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
]


def grab_banner(target, port):
	try:
		sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
		sock.settimeout(2)
		sock.connect((target, port))
		
		banner = sock.recv(1024).decode(errors="ignore").strip()
		sock.close()

		return banner if banner else "No Banner Returned"

	except Exception:
		return "Banner Unavailable"




def scan_port(target, port):
	try:
		sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
		sock.settimeout(1)

		result = sock.connect_ex((target, port))
		sock.close()

		return result == 0

	except socket.gaierror:
		print ('Error: Could not resolve target.')
		return False
	except KeyboardInterrupt:
		print ("\nScan stopped by user.")
		exit()



def check_security_headers(url):
	print("\nChecking HTTP security headers")
	print("--------------------------------")

	try:
		if not url.startswith("http://") and not url.startswith("https://"):
			url = "http://" + url

		response = requests.get(url, timeout=5)

		for header in SECURITY_HEADERS:
			if header in response.headers:
				print(f"[FOUND]	{header}")
			else:
				print(f"[MISSING] {header}")

	except requests.exceptions.RequestException as error:
		print(f"Error checking headers: {error}")

def validate_target(target):
	try:
		socket.gethostbyname(target)
		return True
	except socket.gaierror:
		return False

def save_text_report(target, open_ports):
	os.makedirs("reports", exist_ok=True)

	timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
	filename = f"reports/scan_report_{timestamp}.txt"

	with open(filename, "w") as file:
		file.write("Network Security Scanner Report\n")
		file.write("---------------------------------")
		file.write(f"Target: {target}\n")
		file.write(f"Scan time: {timestamp}\n\n")
		file.write(f"Open ports found: {open_ports}\n")

	print(f"\nReport saved to: {filename}")

def save_json_report(target, open_ports):
	os.makedirs("reports", exist_ok=True)

	timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
	filename = f"reports/scan_report_{timestamp}.json"

	report_data = {
		"target": target,
		"scan_time": timestamp,
		"open_ports": open_ports
	}

	with open(filename, "w") as file:
		json.dump(report_data, file, indent=4)

	print(f"JSON report saved to: {filename}")

def main():
	console.print("\n[bold cyan]Network Security Scanner[/bold cyan]")
	console.print('[cyan]------------------------[/cyan]')

	
	print("\nSelect an option:")
	print("1. Port Scan")
	print("2. Security Header Check")

	
	choice = input ("\nEnter your choice (1-2): ")

	target = input("Enter target IP Address or Domain: ")

	if not validate_target(target):
		print("Invalid target. Could not resolve IP address or domain.")
		return

	if choice == "1":
	
		print(f"\nScanning Target: {target}\n")

		port_input = input("Enter ports to scan, seperated by commas, or press Enter for common ports: ")

		try:
			if port_input.strip():
				ports_to_scan = [int(port.strip()) for port in port_input.split(",")]
			
				for port in ports_to_scan:
					if port < 1 or port > 65535:
						print("Invalid port number. Ports must be between 1 and 65535.")
						return

			else:
				ports_to_scan = COMMON_PORTS

		except ValueError:
			print("Invalid input. Use numbers seperated by commas, for example: 80,443,8080")
			return

		open_ports = []

		for port in ports_to_scan:
			if scan_port(target, port):
				console.print(f"[green][OPEN][/green] Port {port}")
				banner = grab_banner(target, port)
				print(f"	Banner: {banner}")
				open_ports.append(port)
			else:
				console.print(f"[red][CLOSED][/red] Port {port}")

		console.print("\n[bold]Scan Summary[/bold]")
		console.print("--------------")
		console.print(f"Open ports found: {open_ports if open_ports else 'None'}")

		save_text_report(target, open_ports)

		save_json_report(target, open_ports)

	elif choice == "2":
		check_security_headers(target)

	else:
		print("Invalid option selected.")


	target = input('Enter Target IP address or domain:')
	print(f'\nScanning Target: {target}\n')

	open_ports = []

	for port in COMMON_PORTS:
		if scan_port(target, port):
			print(f"[OPEN] Port {port}")
			banner = grab_banner(target, port)
			print(f"	Banner: {banner}")
			open_ports.append(port)
		else:
			print(f"[CLOSED] Port {port}")

	print("\nScan Summary")
	print("--------------")
	print(f"Open ports found: {open_ports}")


	check_headers = input("\nCheck website security headers? yes/no: ")


	if check_headers.lower() == "yes":
		check_security_headers(target)


if __name__ == "__main__":
	main()
