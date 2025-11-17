#!/usr/bin/env python3
"""
Network Scanner Script
Uses rustscan to discover hosts, creates organized folder structure,
and performs comprehensive nmap scans.
"""

import subprocess
import os
import re
import sys
import argparse
from pathlib import Path
from typing import List, Set


class NetworkScanner:
    def __init__(self, target: str, output_dir: str = "scan_results"):
        """
        Initialize the Network Scanner.
        
        Args:
            target: Network range to scan (e.g., "192.168.1.0/24" or "10.0.0.0/16")
            output_dir: Base directory for scan results
        """
        self.target = target
        self.output_dir = Path(output_dir)
        self.discovered_hosts: Set[str] = set()
        
    def check_dependencies(self) -> bool:
        """Check if rustscan and nmap are installed."""
        print("[*] Checking dependencies...")
        
        try:
            result = subprocess.run(
                ["rustscan", "--version"],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode != 0:
                print("[!] Error: rustscan not found or not working")
                return False
            print("[+] rustscan found")
        except FileNotFoundError:
            print("[!] Error: rustscan not found. Please install rustscan.")
            print("    Install: cargo install rustscan")
            return False
        except subprocess.TimeoutExpired:
            print("[!] Error: rustscan timeout")
            return False
        
        try:
            result = subprocess.run(
                ["nmap", "--version"],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode != 0:
                print("[!] Error: nmap not found or not working")
                return False
            print("[+] nmap found")
        except FileNotFoundError:
            print("[!] Error: nmap not found. Please install nmap.")
            return False
        except subprocess.TimeoutExpired:
            print("[!] Error: nmap timeout")
            return False
        
        return True
    
    def run_rustscan(self) -> List[str]:
        """
        Run rustscan to discover hosts on the network.
        
        Returns:
            List of discovered IP addresses
        """
        print(f"\n[*] Running rustscan on {self.target}...")
        print("[*] This may take a while...")
        
        try:
            # Run rustscan with common ports first to discover hosts
            # Using -a for address and -r for port range
            cmd = [
                "rustscan",
                "-a", self.target,
                "-r", "1-1000",  # Scan common ports to discover hosts faster
                "--ulimit", "5000",  # Increase ulimit for faster scanning
                "--", "-sV", "-sC", "--open"  # Nmap arguments
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600  # 10 minute timeout
            )
            
            if result.returncode != 0:
                print(f"[!] rustscan returned error code {result.returncode}")
                print(f"[!] stderr: {result.stderr[:500]}")
                return []
            
            # Parse IP addresses from rustscan output
            ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
            ips = re.findall(ip_pattern, result.stdout)
            
            # Filter out common false positives (like 0.0.0.0)
            valid_ips = []
            for ip in set(ips):
                parts = ip.split('.')
                if all(0 <= int(part) <= 255 for part in parts):
                    if ip not in ['0.0.0.0', '127.0.0.1', '255.255.255.255']:
                        valid_ips.append(ip)
            
            self.discovered_hosts = set(valid_ips)
            
            print(f"[+] Discovered {len(self.discovered_hosts)} host(s)")
            for ip in sorted(self.discovered_hosts):
                print(f"    - {ip}")
            
            # Save initial rustscan output
            if self.output_dir.exists():
                rustscan_output_file = self.output_dir / "rustscan_initial_scan.txt"
                with open(rustscan_output_file, 'w') as f:
                    f.write("=== Rustscan Initial Discovery Scan ===\n")
                    f.write(f"Target: {self.target}\n")
                    f.write(f"Command: {' '.join(cmd)}\n\n")
                    f.write(result.stdout)
                    if result.stderr:
                        f.write("\n\n=== STDERR ===\n")
                        f.write(result.stderr)
            
            return list(self.discovered_hosts)
            
        except subprocess.TimeoutExpired:
            print("[!] rustscan timed out")
            return []
        except Exception as e:
            print(f"[!] Error running rustscan: {e}")
            return []
    
    def create_folder_structure(self, host_ip: str) -> Path:
        """
        Create folder structure for a discovered host.
        
        Args:
            host_ip: IP address of the host
            
        Returns:
            Path to the host's base directory
        """
        # Create host directory (using IP as hostname if hostname not available)
        host_dir = self.output_dir / f"System_{host_ip.replace('.', '_')}"
        
        # Create subdirectories
        dirs = [
            host_dir / "enumeration",
            host_dir / "exploits",
            host_dir / "proofs",
            host_dir / "screenshots"
        ]
        
        for dir_path in dirs:
            dir_path.mkdir(parents=True, exist_ok=True)
        
        # Create placeholder files
        (host_dir / "exploits" / "exploit.py").touch()
        (host_dir / "exploits" / "local_script.sh").touch()
        (host_dir / "proofs" / "local.txt").touch()
        (host_dir / "proofs" / "proof.txt").touch()
        
        print(f"[+] Created folder structure for {host_ip}: {host_dir}")
        
        return host_dir
    
    def run_comprehensive_nmap_scan(self, host_ip: str, host_dir: Path):
        """
        Run comprehensive nmap scan (TCP and UDP) on a host.
        
        Args:
            host_ip: IP address to scan
            host_dir: Directory path for this host
        """
        enumeration_dir = host_dir / "enumeration"
        
        print(f"\n[*] Running comprehensive nmap scan on {host_ip}...")
        print("[*] This will scan all TCP and UDP ports - this may take a very long time...")
        
        # TCP Full Port Scan
        print(f"[*] Running TCP full port scan on {host_ip}...")
        tcp_scan_file = enumeration_dir / "nmap_tcp_full_scan.txt"
        
        try:
            tcp_cmd = [
                "nmap",
                "-p-",  # All ports
                "-sV",  # Version detection
                "-sC",  # Default scripts
                "-A",   # Aggressive scan (OS detection, version detection, script scanning, traceroute)
                "-oN", str(tcp_scan_file),  # Normal output
                "-oX", str(enumeration_dir / "nmap_tcp_full_scan.xml"),  # XML output
                host_ip
            ]
            
            result = subprocess.run(
                tcp_cmd,
                capture_output=True,
                text=True,
                timeout=3600  # 1 hour timeout for full port scan
            )
            
            with open(tcp_scan_file, 'a') as f:
                f.write(f"\n\n=== Command: {' '.join(tcp_cmd)} ===\n")
                if result.stderr:
                    f.write(f"\n=== STDERR ===\n{result.stderr}\n")
            
            print(f"[+] TCP scan completed for {host_ip}")
            
        except subprocess.TimeoutExpired:
            print(f"[!] TCP scan timed out for {host_ip}")
            with open(tcp_scan_file, 'a') as f:
                f.write("\n\n[!] Scan timed out after 1 hour\n")
        except Exception as e:
            print(f"[!] Error during TCP scan: {e}")
        
        # UDP Scan (common ports first, then top 1000)
        print(f"[*] Running UDP scan on {host_ip}...")
        udp_scan_file = enumeration_dir / "nmap_udp_scan.txt"
        
        try:
            # UDP scan is slower, so we'll do top 1000 UDP ports
            udp_cmd = [
                "nmap",
                "-sU",  # UDP scan
                "--top-ports", "1000",  # Top 1000 UDP ports
                "-sV",  # Version detection
                "-sC",  # Default scripts
                "-oN", str(udp_scan_file),
                "-oX", str(enumeration_dir / "nmap_udp_scan.xml"),
                host_ip
            ]
            
            result = subprocess.run(
                udp_cmd,
                capture_output=True,
                text=True,
                timeout=3600  # 1 hour timeout
            )
            
            with open(udp_scan_file, 'a') as f:
                f.write(f"\n\n=== Command: {' '.join(udp_cmd)} ===\n")
                if result.stderr:
                    f.write(f"\n=== STDERR ===\n{result.stderr}\n")
            
            print(f"[+] UDP scan completed for {host_ip}")
            
        except subprocess.TimeoutExpired:
            print(f"[!] UDP scan timed out for {host_ip}")
            with open(udp_scan_file, 'a') as f:
                f.write("\n\n[!] Scan timed out after 1 hour\n")
        except Exception as e:
            print(f"[!] Error during UDP scan: {e}")
        
        # Create combined nmap_scan.txt with both results
        combined_scan_file = enumeration_dir / "nmap_scan.txt"
        with open(combined_scan_file, 'w') as combined:
            combined.write(f"=== Comprehensive Nmap Scan Results for {host_ip} ===\n\n")
            combined.write("=== TCP Full Port Scan ===\n")
            if tcp_scan_file.exists():
                with open(tcp_scan_file, 'r') as f:
                    combined.write(f.read())
            combined.write("\n\n=== UDP Top 1000 Ports Scan ===\n")
            if udp_scan_file.exists():
                with open(udp_scan_file, 'r') as f:
                    combined.write(f.read())
        
        print(f"[+] All scans saved to {enumeration_dir}")
    
    def run(self):
        """Main execution method."""
        print("=" * 60)
        print("Network Scanner - Rustscan + Nmap Integration")
        print("=" * 60)
        
        # Check dependencies
        if not self.check_dependencies():
            print("\n[!] Please install missing dependencies before continuing.")
            sys.exit(1)
        
        # Create output directory
        self.output_dir.mkdir(parents=True, exist_ok=True)
        print(f"\n[*] Output directory: {self.output_dir.absolute()}")
        
        # Run rustscan
        hosts = self.run_rustscan()
        
        if not hosts:
            print("\n[!] No hosts discovered. Exiting.")
            return
        
        # Create folder structure for each host
        print("\n[*] Creating folder structures...")
        host_dirs = {}
        for host_ip in hosts:
            host_dir = self.create_folder_structure(host_ip)
            host_dirs[host_ip] = host_dir
        
        # Run comprehensive nmap scans
        print("\n[*] Starting comprehensive nmap scans...")
        for host_ip in hosts:
            self.run_comprehensive_nmap_scan(host_ip, host_dirs[host_ip])
        
        print("\n" + "=" * 60)
        print("[+] Scan complete!")
        print(f"[+] Results saved to: {self.output_dir.absolute()}")
        print("=" * 60)


def main():
    parser = argparse.ArgumentParser(
        description="Network scanner using rustscan and nmap",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python network_scanner.py 192.168.1.0/24
  python network_scanner.py 10.0.0.0/16 -o my_scans
  python network_scanner.py 172.16.0.0/24
        """
    )
    
    parser.add_argument(
        "target",
        help="Network range to scan (e.g., 192.168.1.0/24, 10.0.0.0/16)"
    )
    
    parser.add_argument(
        "-o", "--output",
        default="scan_results",
        help="Output directory for scan results (default: scan_results)"
    )
    
    args = parser.parse_args()
    
    scanner = NetworkScanner(args.target, args.output)
    scanner.run()


if __name__ == "__main__":
    main()
