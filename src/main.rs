mod protocol;

use std::fmt::Debug;
use pcap::{Capture, Device, Packet, PacketHeader};
use protocol::ipv4::Ip4Header;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug)]
struct HeaderInfo {
    time: i64,
    cap_len: u32,
    pack_len: u32,
}

#[derive(Debug)]
struct PacketData {
    dump: Vec<u8>,
}

#[derive(Debug)]
struct PacketInfo {
    header: PacketHeader,
    data: Vec<u8>,
}

impl From<Packet<'_>> for PacketInfo {
    fn from(packet: Packet<'_>) -> Self {
        PacketInfo { header: *packet.header , data: packet.data.to_vec() }
    }
}

fn main() -> Result<()>{
    println!("Starting packet capture... (Press Ctrl+C to stop)");
    
    loop {
        let packet = get_packet()?;
        let header_info = packet_header(&packet)?;
        let packet_data = packet_data(packet)?;

        println!("\n--- New Packet ---");
        println!("Time: {}, Captured: {} bytes, Original: {} bytes", 
                 header_info.time, header_info.cap_len, header_info.pack_len);
        println!("{:?}", packet_data.dump);

        println!("\n--- IPv4 Info ---");

        match get_ip(&packet_data) {
            Ok(ip) => {
                println!("IPv4 Route: {}", ip);
            }
            Err(e) => {
                println!("Skipped packet: {}", e);
            }
        }
    }
}

// TODO: Get all available devices
fn get_devices() -> Result<Device> {
    let device = match Device::lookup()? {
        Some(device) => device,
        None => {
            eprintln!("No device located");
            eprintln!("Try running with sudo");

            std::process::exit(1);
        }
    };

    Ok(device)
}

fn get_packet() -> Result<PacketInfo> {
    let device = get_devices()?;
    let mut cap = Capture::from_device(device)?
        .timeout(5000)
        .open()?;

    // Filter for IPv4 packets only
    cap.filter("ip", true)?;

    let packet = cap.next_packet()?;

    Ok(packet.into())
}

fn packet_header(packet: &PacketInfo) -> Result<HeaderInfo> {
    let header = HeaderInfo {
        time: packet.header.ts.tv_sec,
        cap_len: packet.header.caplen,
        pack_len: packet.header.len,
    };

    Ok(header)
}

fn packet_data(packet: PacketInfo) -> Result<PacketData> {
    let data = PacketData {
        dump: packet.data,
    };

    Ok(data)
}

fn get_ip(data: &PacketData) -> Result<Ip4Header> {
    // Skip Ethernet header (14 bytes) to get to IP header
    if data.dump.len() < 14 {
        return Err("Packet too short to contain Ethernet header".into());
    }
    
    // Debug: Check Ethernet frame type
    let ethertype = u16::from_be_bytes([data.dump[12], data.dump[13]]);
    println!("EtherType: 0x{:04X}", ethertype);
    
    // Check if this is actually an IPv4 packet (EtherType 0x0800)
    if ethertype != 0x0800 {
        return Err(format!("Not an IPv4 packet. EtherType: 0x{:04X} (expected 0x0800)", ethertype).into());
    }
    
    let ip_data = &data.dump[14..]; // Skip Ethernet header
    
    // Debug: Show first few bytes of IP header
    if ip_data.len() >= 4 {
        println!("First 4 bytes of IP header: {:02X} {:02X} {:02X} {:02X}", 
                 ip_data[0], ip_data[1], ip_data[2], ip_data[3]);
        println!("Version: {}, IHL: {}", (ip_data[0] >> 4) & 0x0F, ip_data[0] & 0x0F);
    }
    
    let ip = Ip4Header::parse(ip_data)?;
    Ok(ip)
}
