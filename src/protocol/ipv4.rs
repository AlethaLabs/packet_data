use core::fmt;

#[derive(Debug)]
pub enum ParseErr {
    LacksData,
    LacksLen,
    InvalidVersion,
}

impl fmt::Display for ParseErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseErr::LacksData => write!(f, "Insufficient Data, less than 20 bytes"),
            ParseErr::LacksLen => write!(f, "Length of Data is insufficient"),
            ParseErr::InvalidVersion => write!(f, "Not IPv4"), 
        }
    }
}

impl std::error::Error for ParseErr {}

#[derive(Debug)]
pub struct Ip4Header {
    pub version: u8,
    pub header_len: u8,
    pub type_of_service: u8,
    pub total_len: u16,
    pub id: u16,
    pub flags: u16,
    pub fragment_offset: u16,
    pub life_span: u8,
    pub checksum: u16,
    pub source: [u8; 4],
    pub destination: [u8; 4],
}

impl Ip4Header {
    pub fn parse(data: &[u8]) -> Result<Self, ParseErr> {
        // Check minimum length of IP header, no less than 20 bytes
        if data.len() < 20 {
            return Err(ParseErr::LacksData);
        }

        let (version, header_len, type_of_service) = Self::metadata(data)?;
        
        if (header_len as usize) > data.len() {
            return Err(ParseErr::LacksLen);
        }

        let (total_len, id, life_span, checksum) = Self::packet_info(data);
        let (flags, fragment_offset) = Self::fragment(data);
        let (source, destination) = Self::addrs(data);

        Ok(Ip4Header { 
            version, 
            header_len, 
            type_of_service, 
            total_len, 
            id, 
            flags, 
            fragment_offset, 
            life_span, 
            checksum, 
            source, 
            destination,
        })
    }

    /// Header metadata: version, header length, and type of service
    fn metadata(data: &[u8]) -> Result<(u8, u8, u8), ParseErr> {
        let ihl = data[0]; // ihl - Internet Header Length
        let version = (ihl >> 4) & 0x0F;
        let header_len = (ihl & 0x0F) * 4; 
        let type_of_service = data[1];

        if version != 4 {
            return Err(ParseErr::InvalidVersion);
        }

        Ok((version, header_len, type_of_service))
    }

    /// Packet information: total length, ID, TTL, and checksum
    fn packet_info(data: &[u8]) -> (u16, u16, u8, u16) {
        let total_len = u16::from_be_bytes([data[2], data[3]]);
        let id = u16::from_be_bytes([data[4], data[5]]);
        let life_span = data[8]; // TTL field
        let checksum = u16::from_be_bytes([data[10], data[11]]);
        
        (total_len, id, life_span, checksum)
    }

    /// Fragmentation info: flags and fragment offset
    fn fragment(data: &[u8]) -> (u16, u16) {
        // Get flags from bytes 6-7 [3 bits flags | 13 bits fragment offset]
        let fragments = u16::from_be_bytes([data[6], data[7]]);
        let flags = (fragments >> 13) & 0x07;
        let fragment_offset = fragments & 0x1FFF;
        
        (flags, fragment_offset)
    }

    /// IP addresses: source and destination
    fn addrs(data: &[u8]) -> ([u8; 4], [u8; 4]) {
        let source = [data[12], data[13], data[14], data[15]];
        let destination = [data[16], data[17], data[18], data[19]];
        
        (source, destination)
    }
}

impl fmt::Display for Ip4Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "IPv4 Header:")?;
        writeln!(f, "  Version: {}", self.version)?;
        writeln!(f, "  Header Length: {} bytes", self.header_len)?;
        writeln!(f, "  Type of Service: 0x{:02X}", self.type_of_service)?;
        writeln!(f, "  Total Length: {} bytes", self.total_len)?;
        writeln!(f, "  Identification: 0x{:04X}", self.id)?;
        writeln!(f, "  Flags: 0b{:03b}", self.flags)?;
        writeln!(f, "  Fragment Offset: {}", self.fragment_offset)?;
        writeln!(f, "  TTL: {}", self.life_span)?;
        writeln!(f, "  Checksum: 0x{:04X}", self.checksum)?;
        writeln!(f, "  Source: {}.{}.{}.{}", 
                 self.source[0], self.source[1], self.source[2], self.source[3])?;
        write!(f, "  Destination: {}.{}.{}.{}", 
               self.destination[0], self.destination[1], self.destination[2], self.destination[3])
    }
}