#!/usr/bin/env python3
"""
Smart Network Monitor - Detects and avoids self-referential loops
"""

import os
import sys
import re
import time
import signal
import subprocess
import threading
from datetime import datetime
from collections import defaultdict

# Import our custom library
from iplookup import IPLookup, SQLiteCache, is_private_ip, format_bytes


class SmartNetworkMonitor:
    def __init__(self):
        # Generate timestamped filenames
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_file = f"traffic_analysis_{timestamp}.log"
        self.stats_file = f"traffic_stats_{timestamp}.log"

        # Track when monitoring started
        self.start_time = datetime.now()

        # Initialize IP lookup library
        self.ip_lookup = IPLookup(cache=SQLiteCache("network_monitor_cache.db"))

        # Data structures for tracking
        self.ip_stats = defaultdict(lambda: {'bytes': 0, 'packets': 0})
        self.lock = threading.Lock()

        # Track our own API calls to avoid self-referential loops
        self.active_api_calls = set()  # IPs we're currently looking up
        self.known_api_servers = set()  # API servers we've discovered

        # Control flags
        self.running = True

        # Setup signal handlers
        signal.signal(signal.SIGINT, self.cleanup)
        signal.signal(signal.SIGTERM, self.cleanup)

        # Initialize log files
        self._init_logs()

    def _init_logs(self):
        """Initialize log files with headers"""
        header = "=== Smart Network Monitor (Avoids self-referential loops) ===\n"
        header += f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        header += "[TIME]     [IP ADDRESS]      [COUNTRY]  [BYTES]    [PACKETS]  [ORGANIZATION]  [SOURCE]      [NOTES]\n"
        header += "=================================================================================================\n"

        with open(self.log_file, 'w') as f:
            f.write(header)

    def _parse_tcpdump_line(self, line):
        """Parse tcpdump output to extract IP and bytes"""
        pattern = r'(\d+\.\d+\.\d+\.\d+)\.(443|80):.*length\s+(\d+)'
        match = re.search(pattern, line)

        if match:
            ip = match.group(1)
            port = match.group(2)
            length = int(match.group(3))
            return ip, length

        return None, None

    def _detect_api_server(self, ip):
        """Check if this IP is likely an API server"""
        # Common API server patterns
        api_indicators = [
            'ip-api.com',
            'ipapi.co',
            'ipinfo.io',
            'ipgeolocation.io',
            'freegeoip.app'
        ]

        try:
            # Quick reverse DNS lookup to detect API servers
            import subprocess
            result = subprocess.run(['nslookup', ip],
                                  capture_output=True, text=True, timeout=2)

            output = result.stdout.lower()
            for indicator in api_indicators:
                if indicator in output:
                    return True, f"Detected as {indicator}"
        except:
            pass

        return False, None

    def _start_tcpdump(self):
        """Start tcpdump process"""
        try:
            cmd = ['sudo', 'tcpdump', '-n', '-i', 'any', 'tcp port 443 or tcp port 80']
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            return process
        except FileNotFoundError:
            print("Error: tcpdump not found. Install with:")
            print("  macOS: brew install tcpdump")
            print("  Ubuntu: sudo apt-get install tcpdump")
            sys.exit(1)
        except PermissionError:
            print("Error: sudo privileges required")
            sys.exit(1)

    def _update_ip_stats(self, ip, bytes_count):
        """Update statistics for an IP address"""
        with self.lock:
            self.ip_stats[ip]['bytes'] += bytes_count
            self.ip_stats[ip]['packets'] += 1

    def _smart_ip_lookup(self, ip):
        """Smart IP lookup that avoids self-referential loops"""
        # Default result
        default_result = {
            'country': '??',
            'org': 'Unknown',
            'source': 'unknown',
            'notes': 'Unknown error'
        }

        try:
            # Skip private IPs
            if is_private_ip(ip):
                return {
                    'country': 'PR',
                    'org': 'Private',
                    'source': 'private',
                    'notes': 'Private IP address'
                }

            # Skip if we're currently looking up this IP (avoid recursion)
            if ip in self.active_api_calls:
                return {
                    'country': '??',
                    'org': 'Self-referential',
                    'source': 'self',
                    'notes': 'Avoiding recursive lookup'
                }

            # Skip known API servers
            if ip in self.known_api_servers:
                return {
                    'country': '??',
                    'org': 'API Server',
                    'source': 'api-server',
                    'notes': 'API server - skipping lookup'
                }

            # Detect if this might be an API server
            is_api, api_info = self._detect_api_server(ip)
            if is_api:
                self.known_api_servers.add(ip)
                return {
                    'country': '??',
                    'org': 'API Server',
                    'source': 'detected-api',
                    'notes': api_info
                }

            # Add to active lookups to prevent recursion
            self.active_api_calls.add(ip)

            # Perform the actual lookup
            result = self.ip_lookup.lookup(ip, use_cache=True)

            # Validate result
            if not result or not isinstance(result, dict):
                print(f"Warning: Invalid lookup result for {ip}: {result}")
                return default_result

            # Ensure required fields exist
            if 'country' not in result:
                result['country'] = '??'
            if 'org' not in result:
                result['org'] = 'Unknown'
            if 'source' not in result:
                result['source'] = 'unknown'

            # Add notes if this was a cache hit
            if result.get('timestamp', 0) > time.time() - 300:  # Recent lookup
                result['notes'] = 'Cache hit'
            else:
                result['notes'] = 'API lookup'

            return result

        except Exception as e:
            print(f"Warning: IP lookup failed for {ip}: {e}")
            return {
                'country': '??',
                'org': 'Error',
                'source': 'error',
                'notes': f'Lookup failed: {str(e)[:50]}'
            }
        finally:
            # Remove from active lookups
            self.active_api_calls.discard(ip)

    def _log_ip_activity(self, ip, bytes_count):
        """Log IP activity to console and file"""
        # Smart IP lookup with loop detection
        ip_info = self._smart_ip_lookup(ip)

        # Update statistics
        self._update_ip_stats(ip, bytes_count)

        # Get current stats
        with self.lock:
            total_bytes = self.ip_stats[ip]['bytes']
            total_packets = self.ip_stats[ip]['packets']

        # Format output
        timestamp = datetime.now().strftime("%H:%M:%S")
        human_bytes = format_bytes(total_bytes)
        country = ip_info['country']
        org = ip_info['org']
        source = ip_info.get('source', 'unknown')
        notes = ip_info.get('notes', '')

        # Format output line with notes column
        line = f"[{timestamp}] {ip:<15} -> {country:<8} {human_bytes:<9} {total_packets:<8} {org:<20} {source:<12} {notes}"

        # Print to console and log file
        print(line)
        with open(self.log_file, 'a') as f:
            f.write(line + '\n')

    def _generate_summary(self):
        """Generate comprehensive traffic summary (like the original bash script)"""
        print("\n=== TRAFFIC SUMMARY ===\n")

        # Get library statistics with error handling
        try:
            lib_stats = self.ip_lookup.get_stats()
            if not lib_stats or not isinstance(lib_stats, dict):
                print("Warning: Invalid library stats, using defaults")
                lib_stats = {
                    'lookups': 0,
                    'cache_hits': 0,
                    'rate_limits': 0,
                    'source_calls': {},
                    'cache_hit_rate': 0.0
                }
        except Exception as e:
            print(f"Warning: Error getting library stats: {e}")
            lib_stats = {
                'lookups': 0,
                'cache_hits': 0,
                'rate_limits': 0,
                'source_calls': {},
                'cache_hit_rate': 0.0
            }

        # Create detailed summary header
        summary_header = "=== Traffic Summary: {} ===\n".format(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        summary_header += f"Monitor duration: {self._get_duration()}\n"
        summary_header += f"Smart features enabled: Loop detection, API server detection\n"
        summary_header += f"Total unique IPs tracked: {len(self.ip_stats)}\n"
        summary_header += f"Known API servers: {len(self.known_api_servers)} discovered\n"
        summary_header += f"Total lookups: {lib_stats.get('lookups', 0)}\n"
        summary_header += f"Cache hits: {lib_stats.get('cache_hits', 0)} ({lib_stats.get('cache_hit_rate', 0):.1%})\n"
        summary_header += f"Rate limits: {lib_stats.get('rate_limits', 0)}\n\n"

        # Show API servers discovered
        if self.known_api_servers:
            summary_header += "Discovered API servers (excluded from statistics):\n"
            for api_ip in sorted(self.known_api_servers):
                summary_header += f"  {api_ip}\n"
            summary_header += "\n"

        # Show source usage statistics
        if lib_stats.get('source_calls'):
            summary_header += "IP lookup source usage:\n"
            for source, calls in sorted(lib_stats['source_calls'].items(), key=lambda x: x[1], reverse=True):
                if calls > 0:
                    summary_header += f"  {source}: {calls} calls\n"
            summary_header += "\n"

        # Top IPs section header
        summary_header += "Top IPs by Data Volume (API servers excluded):\n"
        summary_header += "=================================================================================================\n"
        summary_header += "%-18s %-10s %-12s %-10s %-20s %-12s %s\n" % ("IP", "COUNTRY", "BYTES", "PACKETS", "ORGANIZATION", "SOURCE", "NOTES")
        summary_header += "=================================================================================================\n"

        # Write summary header to file
        with open(self.stats_file, 'w') as f:
            f.write(summary_header)

        # Sort IPs by bytes transferred (excluding API servers)
        all_ips = [(ip, stats) for ip, stats in self.ip_stats.items()
                   if ip not in self.known_api_servers and not is_private_ip(ip)]

        sorted_ips = sorted(all_ips, key=lambda x: x[1]['bytes'], reverse=True)[:20]

        total_bytes = sum(stats['bytes'] for _, stats in all_ips)
        total_packets = sum(stats['packets'] for _, stats in all_ips)

        for ip, stats in sorted_ips:
            try:
                bytes_count = stats['bytes']
                packets = stats['packets']

                # Get final IP info with error handling
                ip_info = self._smart_ip_lookup(ip)
                if not ip_info or not isinstance(ip_info, dict):
                    print(f"Warning: Invalid IP info for {ip}, using defaults")
                    ip_info = {'country': '??', 'org': 'Unknown', 'source': 'error', 'notes': 'Invalid data'}

                country = ip_info.get('country', '??')
                org = ip_info.get('org', 'Unknown')
                source = ip_info.get('source', 'unknown')
                notes = ip_info.get('notes', '')
                human_bytes = format_bytes(bytes_count)

                # Format line (matches bash script format)
                line = "%-18s %-10s %-12s %-10s %-20s %-12s %s" % (ip, country, human_bytes, packets, org, source, notes)

                # Print to console and write to file
                print(line)
                with open(self.stats_file, 'a') as f:
                    f.write(line + '\n')

            except Exception as e:
                print(f"Error processing IP {ip}: {e}")
                # Skip problematic IP but continue with others
                continue

        # Add totals and file information
        print(f"\n" + "="*80)
        print(f"TOTALS: {len(all_ips)} unique IPs, {total_packets} packets, {format_bytes(total_bytes)} data")
        print("="*80)

        with open(self.stats_file, 'a') as f:
            f.write(f"\n{'='*80}\n")
            f.write(f"TOTALS: {len(all_ips)} unique IPs, {total_packets} packets, {format_bytes(total_bytes)} data\n")
            f.write(f"{'='*80}\n\n")
            f.write(f"Detailed log: {self.log_file}\n")
            f.write(f"Summary saved: {self.stats_file}\n")

        print(f"\nDetailed log: {self.log_file}")
        print(f"Summary saved: {self.stats_file}")

    def _get_duration(self):
        """Calculate monitor running duration"""
        if hasattr(self, 'start_time'):
            duration = datetime.now() - self.start_time
            hours, remainder = divmod(int(duration.total_seconds()), 3600)
            minutes, seconds = divmod(remainder, 60)
            return f"{hours}h {minutes}m {seconds}s"
        else:
            return "Unknown"

    def cleanup(self, signum=None, frame=None):
        """Cleanup function called on exit (like the original bash script)"""
        print("\nStopping network monitor and generating summary...")
        self.running = False

        try:
            # Generate comprehensive traffic summary
            self._generate_summary()
        except Exception as e:
            print(f"Error generating summary: {e}")
        finally:
            # Always cleanup library resources
            try:
                self.ip_lookup.cleanup()
            except Exception:
                pass

        print("Network monitor stopped. Summary generated.")
        sys.exit(0)

    def run(self):
        """Main monitoring loop"""
        print("=== Smart Network Monitor (Intelligent loop prevention) ===")
        print(f"Traffic log: {self.log_file}")
        print(f"Statistics: {self.stats_file}")
        print("Press Ctrl+C to stop and generate summary")
        print("")
        print("[TIME]     [IP ADDRESS]      [COUNTRY]  [BYTES]    [PACKETS]  [ORGANIZATION]  [SOURCE]      [NOTES]")
        print("=================================================================================================")

        # Start tcpdump
        tcpdump_process = self._start_tcpdump()

        try:
            for line in iter(tcpdump_process.stdout.readline, ''):
                if not self.running:
                    break

                ip, bytes_count = self._parse_tcpdump_line(line)
                if ip and bytes_count:
                    # Process in background thread to avoid blocking
                    threading.Thread(
                        target=self._log_ip_activity,
                        args=(ip, bytes_count),
                        daemon=True
                    ).start()

        except KeyboardInterrupt:
            pass
        finally:
            tcpdump_process.terminate()
            tcpdump_process.wait()


def main():
    """Main entry point"""
    if os.geteuid() != 0:
        print("Error: This script requires root privileges.")
        print("Run with: sudo python3 monitor_smart.py")
        sys.exit(1)

    monitor = SmartNetworkMonitor()
    monitor.run()


if __name__ == "__main__":
    main()