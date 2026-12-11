import math
import socket
from collections import defaultdict

import dpkt

# Ports used by the protocols we are interested in
# Source: https://en.wikipedia.org/wiki/List_of_TCP_and_UDP_port_numbers
PORT_HTTP = 80
PORT_HTTPS = 443
PORT_FTP_DATA = 20
PORT_FTP_CONTROL = 21
PORT_SSH = 22
PORT_SMTP = 25
PORT_DHCP_1 = 67
PORT_DHCP_2 = 68
PORT_NTP = 123
PORT_DNS = 53


# Constants for detecting SYN scanning
SYN_SENT_MINIMUM = 100
SYN_RECEIVED_MULTIPLIER = 5


# Constants for detecting stealth scanning
STEALTH_SCAN_MINIMUM = 50


# Constants for detecting DNS tunneling
DNS_ENTROPY_THRESHOLD = 4.0
DNS_TUNNELING_MINIMUM = 20


# Test cases for Shannon entropy implementation
SHANNON_ENTROPY_TESTS = [
    ("google.com", 2.6464),
    ("aaaaaaaaaa", 0.0),
    ("4a6f686e20446f65.exfil.example.com", 3.8559),
    ("ab12cd34ef56gh78ij90kl.data.evil.com", 4.6280),
]


def packet_summary(filename: str):
    """Summarizes the number of packets by type in a hierarchical manner."""

    ETHERNET_COUNT = 0
    IP_COUNT = 0
    TCP_COUNT = 0
    UDP_COUNT = 0
    HTTP_COUNT = 0
    HTTPS_COUNT = 0
    FTP_COUNT = 0
    SSH_COUNT = 0
    SMTP_COUNT = 0
    DHCP_COUNT = 0
    NTP_COUNT = 0
    NON_IP_COUNT = 0
    ARP_COUNT = 0

    with open(filename, "rb") as f:
        pcap = dpkt.pcap.Reader(f)
        for timestamp, buf in pcap:
            eth = dpkt.ethernet.Ethernet(buf)

            ETHERNET_COUNT += 1

            if isinstance(eth.data, dpkt.ip.IP) or isinstance(eth.data, dpkt.ip6.IP6):         
                    IP_COUNT += 1
            else:
                NON_IP_COUNT += 1
                if isinstance(eth.data, dpkt.arp.ARP):
                    ARP_COUNT += 1
                continue

            if isinstance(eth.data, dpkt.ip.IP):  
                ip = eth.data
            
                if isinstance(ip.data, dpkt.tcp.TCP):
                        TCP_COUNT += 1
                        tcp = ip.data
                        ports = {tcp.sport, tcp.dport}

                        if PORT_HTTP in ports:
                            HTTP_COUNT += 1
                        if PORT_HTTPS in ports:
                            HTTPS_COUNT += 1
                        if PORT_FTP_DATA in ports or PORT_FTP_CONTROL in ports:
                            FTP_COUNT += 1
                        if PORT_SSH in ports:
                            SSH_COUNT += 1
                        if PORT_SMTP in ports:
                            SMTP_COUNT += 1

                elif isinstance(ip.data, dpkt.udp.UDP):
                    UDP_COUNT += 1
                    udp = ip.data
                    ports = {udp.sport, udp.dport}

                    if PORT_DHCP_1 in ports or PORT_DHCP_2 in ports:
                        DHCP_COUNT += 1
                    if PORT_NTP in ports:
                        NTP_COUNT += 1
    
    print("Packet Summary:")
    print(f"Ethernet: {ETHERNET_COUNT}")
    print(f"    IP: {IP_COUNT}")
    print(f"        TCP: {TCP_COUNT}")
    print(f"            HTTP: {HTTP_COUNT}")
    print(f"            HTTPS: {HTTPS_COUNT}")
    print(f"            FTP: {FTP_COUNT}")
    print(f"            SSH: {SSH_COUNT}")
    print(f"            SMTP: {SMTP_COUNT}")
    print(f"        UDP: {UDP_COUNT}")
    print(f"            DHCP: {DHCP_COUNT}")
    print(f"            NTP: {NTP_COUNT}")
    print(f"Non-IP: {NON_IP_COUNT}")
    print(f"    ARP: {ARP_COUNT}")
    print()


def subnet_summary(filename: str):
    """Summarizes the different subnets appearing in the packets."""
    subnets = defaultdict(int) 

    with open(filename, "rb") as f:
        pcap = dpkt.pcap.Reader(f)
        for timestamp, buf in pcap:
            eth = dpkt.ethernet.Ethernet(buf)

            if not isinstance(eth.data, dpkt.ip.IP):
                continue

            ip = eth.data

            for address in (ip.src, ip.dst):
                ip_address = socket.inet_ntoa(address)
                split_ip_address = ip_address.split(".")
                subnet = ".".join(split_ip_address[:2])
                subnets[subnet] += 1
    
    sorted_subnets = dict(sorted(subnets.items(), key=lambda item: item[1], reverse=True))
    print("Subnet Summary:")
    for subnet, count in sorted_subnets.items():
        print(f"{subnet:<12}{count:>8}")
    print()

def detect_syn_scanning(filename: str):
    """Detects IP addresses that potentially performed SYN scans."""

    SYN_sent = defaultdict(int) 
    SYN_ACK_received = defaultdict(int) 
    SYN_sent_received = defaultdict(int) 

    with open(filename, "rb") as f:
        pcap = dpkt.pcap.Reader(f)
        for timestamp, buf in pcap:
            eth = dpkt.ethernet.Ethernet(buf)

            if not isinstance(eth.data, dpkt.ip.IP):
                continue
    
            ip = eth.data

            if not isinstance(ip.data, dpkt.tcp.TCP):
                continue
            
            tcp = ip.data
            src_ip = socket.inet_ntoa(ip.src)
            dst_ip = socket.inet_ntoa(ip.dst)

            if tcp.flags == dpkt.tcp.TH_SYN:
                SYN_sent[src_ip] += 1
            if tcp.flags == (dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK):
                SYN_ACK_received[dst_ip] += 1

    IP_list = set(SYN_sent.keys()) | set(SYN_ACK_received.keys())
    for address in IP_list:
        sent = SYN_sent[address]
        received = SYN_ACK_received[address]

        if (sent > received * SYN_RECEIVED_MULTIPLIER) and sent >= SYN_SENT_MINIMUM:
            SYN_sent_received[address] = (sent, received)

    print("SYN Scanners (sent, received):")
    SYN_sent_received_sorted = sorted(SYN_sent_received.items(), key=lambda x: socket.inet_aton(x[0]))
    for address, values in SYN_sent_received_sorted:
        sent, receieved = values
        print(f"{address} ({sent}, {receieved})")
    print()


def detect_stealth_scans(filename: str):
    """Detects IP addresses that potentially performed stealth scans."""
    FIN_scan = defaultdict(int) 
    NULL_scan = defaultdict(int)
    XMAS_scan = defaultdict(int)
    full_scan = []

    with open(filename, "rb") as f:
        pcap = dpkt.pcap.Reader(f)
        for timestamp, buf in pcap:
            eth = dpkt.ethernet.Ethernet(buf)

            if not isinstance(eth.data, dpkt.ip.IP):
                continue
    
            ip = eth.data

            if not isinstance(ip.data, dpkt.tcp.TCP):
                continue
            
            tcp = ip.data
            ip_sport = socket.inet_ntoa(ip.src)
            ip_dport = socket.inet_ntoa(ip.dst)

            if tcp.flags == dpkt.tcp.TH_FIN:
                FIN_scan[ip_sport] += 1
            elif tcp.flags == 0:
                NULL_scan[ip_sport] += 1
            else:
                if (tcp.flags & dpkt.tcp.TH_FIN) and (tcp.flags & dpkt.tcp.TH_PUSH) and (tcp.flags & dpkt.tcp.TH_URG) and not (tcp.flags & dpkt.tcp.TH_SYN) and not (tcp.flags & dpkt.tcp.TH_ACK) and not (tcp.flags & dpkt.tcp.TH_RST):
                    XMAS_scan[ip_sport] += 1
    
    all_keys = FIN_scan.keys() | NULL_scan.keys() | XMAS_scan.keys()
    IP_list = dict.fromkeys(all_keys)
    for address in IP_list:
        if address in FIN_scan and FIN_scan[address] >= STEALTH_SCAN_MINIMUM:
            full_scan.append((address, "FIN", FIN_scan[address]))
        if address in NULL_scan and NULL_scan[address] >= STEALTH_SCAN_MINIMUM:
            full_scan.append((address, "NULL", NULL_scan[address]))
        if address in XMAS_scan and XMAS_scan[address] >= STEALTH_SCAN_MINIMUM:
            full_scan.append((address, "XMAS", XMAS_scan[address]))

    full_scan.sort(key=lambda x: socket.inet_aton(x[0]))
    
    print("Stealth Scanners:")
    for address, scan_type, count in full_scan:
        print(f"{address} ({scan_type}, {count})")
    print()


def detect_arp_spoofing(filename: str):
    """Detects IP addresses that potentially performed ARP spoofing."""
    IP_MAC_addresses = defaultdict(set)

    with open(filename, "rb") as f:
        pcap = dpkt.pcap.Reader(f)
        for timestamp, buf in pcap:
            eth = dpkt.ethernet.Ethernet(buf)

            if not isinstance(eth.data, dpkt.arp.ARP):
                continue

            arp = eth.data

            if arp.op != dpkt.arp.ARP_OP_REPLY:
                continue
            
            sender_IP = socket.inet_ntoa(arp.spa)
            sender_MAC = dpkt.utils.mac_to_str(arp.sha)
            IP_MAC_addresses[sender_IP].add(sender_MAC)

    IP_MAC_addresses = sorted(IP_MAC_addresses.items(), key=lambda x: socket.inet_aton(x[0]))

    print("ARP Spoofing:")
    for address, mac in IP_MAC_addresses:
        if len(mac) > 1:
            print(f"{address} ({', '.join(sorted(mac))})")
    print()


def shannon_entropy(s: str) -> float:
    """Computes the Shannon entropy of a string in bits per character."""
    if not s:
        return 0.0

    counts = defaultdict(int)
    length = len(s)

    for char in s:
        counts[char] += 1

    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy


def test_shannon_entropy():
    """Validates the Shannon entropy implementation against known test cases."""

    all_passed = all(
        abs(shannon_entropy(test_input) - expected) < 0.0001
        for test_input, expected in SHANNON_ENTROPY_TESTS
    )

    print(f"Shannon Entropy Implementation: {'PASS' if all_passed else 'FAIL'}")


def detect_dns_tunneling(filename: str):
    """Detects IP addresses that potentially performed DNS tunneling."""
    suspicious_domain = defaultdict(int)

    with open(filename, "rb") as f:
        pcap = dpkt.pcap.Reader(f)
        for timestamp, buf in pcap:
            eth = dpkt.ethernet.Ethernet(buf)

            if not isinstance(eth.data, dpkt.ip.IP):
                continue
    
            ip = eth.data

            if not isinstance(ip.data, dpkt.udp.UDP):
                continue
            
            udp = ip.data
            udp_sport = udp.sport
            udp_dport = udp.dport

            if PORT_DNS not in (udp_sport, udp_dport):
                continue

            dns = dpkt.dns.DNS(udp.data)
            
            if dns.qr != dpkt.dns.DNS_Q:
                continue
            
            ip_source = socket.inet_ntoa(ip.src)
            
            for query in dns.qd:
                domain_name = query.name

                if domain_name and shannon_entropy(domain_name) > DNS_ENTROPY_THRESHOLD:
                    suspicious_domain[ip_source] += 1
    
    flagged_address = []
    
    for address in suspicious_domain:
        if (suspicious_domain[address] >= DNS_TUNNELING_MINIMUM):
            flagged_address.append((address, suspicious_domain[address]))
    
    flagged_address.sort(key=lambda x: socket.inet_aton(x[0]))
    print("DNS Tunneling:")
    for address, count in flagged_address:
        print(f"{address} ({count})")
    print()

if __name__ == "__main__":
    test_shannon_entropy()
    packet_summary("part1.pcap")
    subnet_summary("part1.pcap")
    detect_syn_scanning("part2.pcap")
    detect_stealth_scans("part3.pcap")
    detect_arp_spoofing("part4.pcap")
    detect_dns_tunneling("part5.pcap")
