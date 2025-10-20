# Packet Data

A simple Rust packet capture and IPv4 header parsing tool using pcap.

## Description

This project captures network packets and parses IPv4 headers, displaying detailed information about each packet including source/destination IPs, TTL, checksum, and other IPv4 header fields.

## Features

- Real-time packet capture using pcap
- IPv4 header parsing with detailed field extraction
- Clean, formatted output of packet information
- Automatic filtering for IPv4 packets only

## Requirements

- Rust (latest stable version)
- libpcap development libraries
- Root/administrator privileges for packet capture

## License

MIT License - see LICENSE file for details.