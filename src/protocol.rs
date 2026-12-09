use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

pub const WISP_V2_MAJOR: u8 = 2;
pub const WISP_V2_MINOR: u8 = 0;

/// Extension IDs defined by the Wisp v2 specification.
pub mod extension_id {
    pub const UDP: u8 = 0x01;
    pub const PASSWORD_AUTH: u8 = 0x02;
    pub const CERT_AUTH: u8 = 0x03;
    pub const MOTD: u8 = 0x04;
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("packet too short: expected at least {expected} bytes, got {actual}")]
    PacketTooShort { expected: usize, actual: usize },

    #[error("unknown packet type: 0x{0:02x}")]
    UnknownPacketType(u8),

    #[error("unknown stream type: 0x{0:02x}")]
    UnknownStreamType(u8),

    #[error("invalid UTF-8 in destination hostname: {0}")]
    InvalidHostname(#[from] std::str::Utf8Error),

    #[error("malformed extension in INFO packet")]
    MalformedExtension,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamType {
    Tcp = 0x01,
    Udp = 0x02,
}

impl TryFrom<u8> for StreamType {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Tcp),
            0x02 => Ok(Self::Udp),
            other => Err(ProtocolError::UnknownStreamType(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CloseReason {
    Unknown = 0x01,
    Voluntary = 0x02,
    UnexpectedNetworkError = 0x03,
    IncompatibleExtensions = 0x04,
    ServerInvalidInfo = 0x41,
    ServerUnreachable = 0x42,
    ServerTimeout = 0x43,
    ServerRefused = 0x44,
    ServerTransferTimeout = 0x47,
    ServerBlocked = 0x48,
    ServerThrottled = 0x49,
    ClientUnexpectedError = 0x81,
}

impl From<u8> for CloseReason {
    fn from(value: u8) -> Self {
        match value {
            0x01 => Self::Unknown,
            0x02 => Self::Voluntary,
            0x03 => Self::UnexpectedNetworkError,
            0x04 => Self::IncompatibleExtensions,
            0x41 => Self::ServerInvalidInfo,
            0x42 => Self::ServerUnreachable,
            0x43 => Self::ServerTimeout,
            0x44 => Self::ServerRefused,
            0x47 => Self::ServerTransferTimeout,
            0x48 => Self::ServerBlocked,
            0x49 => Self::ServerThrottled,
            0x81 => Self::ClientUnexpectedError,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub id: u8,
    pub payload: Bytes,
}

impl Extension {
    pub fn udp() -> Self {
        Self {
            id: extension_id::UDP,
            payload: Bytes::new(),
        }
    }

    pub fn motd(message: impl Into<String>) -> Self {
        Self {
            id: extension_id::MOTD,
            payload: Bytes::from(message.into().into_bytes()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketPayload {
    Connect {
        stream_type: StreamType,
        port: u16,
        hostname: String,
    },
    Data(Bytes),
    Continue {
        buffer_remaining: u32,
    },
    Close {
        reason: CloseReason,
    },
    Info {
        major_version: u8,
        minor_version: u8,
        extensions: Vec<Extension>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub stream_id: u32,
    pub payload: PacketPayload,
}

impl Packet {
    pub fn connect(stream_id: u32, stream_type: StreamType, port: u16, hostname: String) -> Self {
        Self {
            stream_id,
            payload: PacketPayload::Connect {
                stream_type,
                port,
                hostname,
            },
        }
    }

    pub fn data(stream_id: u32, data: Bytes) -> Self {
        Self {
            stream_id,
            payload: PacketPayload::Data(data),
        }
    }

    pub fn continue_pkt(stream_id: u32, buffer_remaining: u32) -> Self {
        Self {
            stream_id,
            payload: PacketPayload::Continue { buffer_remaining },
        }
    }

    pub fn close(stream_id: u32, reason: CloseReason) -> Self {
        Self {
            stream_id,
            payload: PacketPayload::Close { reason },
        }
    }

    pub fn info(major_version: u8, minor_version: u8, extensions: Vec<Extension>) -> Self {
        Self {
            stream_id: 0,
            payload: PacketPayload::Info {
                major_version,
                minor_version,
                extensions,
            },
        }
    }

    /// Parse a binary WebSocket message into a Wisp `Packet`.
    pub fn decode(mut buf: Bytes) -> Result<Self, ProtocolError> {
        if buf.len() < 5 {
            return Err(ProtocolError::PacketTooShort {
                expected: 5,
                actual: buf.len(),
            });
        }

        let packet_type = buf.get_u8();
        let stream_id = buf.get_u32_le();

        let payload = match packet_type {
            0x01 => {
                if buf.len() < 3 {
                    return Err(ProtocolError::PacketTooShort {
                        expected: 8,
                        actual: 5 + buf.len(),
                    });
                }
                let stream_type = StreamType::try_from(buf.get_u8())?;
                let port = buf.get_u16_le();
                let hostname = std::str::from_utf8(&buf)?.to_owned();
                PacketPayload::Connect {
                    stream_type,
                    port,
                    hostname,
                }
            }
            0x02 => PacketPayload::Data(buf),
            0x03 => {
                if buf.len() < 4 {
                    return Err(ProtocolError::PacketTooShort {
                        expected: 9,
                        actual: 5 + buf.len(),
                    });
                }
                let buffer_remaining = buf.get_u32_le();
                PacketPayload::Continue { buffer_remaining }
            }
            0x04 => {
                if buf.is_empty() {
                    return Err(ProtocolError::PacketTooShort {
                        expected: 6,
                        actual: 5,
                    });
                }
                let reason = CloseReason::from(buf.get_u8());
                PacketPayload::Close { reason }
            }
            0x05 => {
                if buf.len() < 2 {
                    return Err(ProtocolError::PacketTooShort {
                        expected: 7,
                        actual: 5 + buf.len(),
                    });
                }
                let major_version = buf.get_u8();
                let minor_version = buf.get_u8();
                let mut extensions = Vec::new();

                while buf.has_remaining() {
                    if buf.len() < 5 {
                        return Err(ProtocolError::MalformedExtension);
                    }
                    let id = buf.get_u8();
                    let len = buf.get_u32_le() as usize;
                    if buf.len() < len {
                        return Err(ProtocolError::MalformedExtension);
                    }
                    let ext_payload = buf.split_to(len);
                    extensions.push(Extension {
                        id,
                        payload: ext_payload,
                    });
                }

                PacketPayload::Info {
                    major_version,
                    minor_version,
                    extensions,
                }
            }
            other => return Err(ProtocolError::UnknownPacketType(other)),
        };

        Ok(Self { stream_id, payload })
    }

    /// Encode this Wisp `Packet` into binary bytes for transmission over WebSocket.
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::new();
        match &self.payload {
            PacketPayload::Connect {
                stream_type,
                port,
                hostname,
            } => {
                buf.reserve(8 + hostname.len());
                buf.put_u8(0x01);
                buf.put_u32_le(self.stream_id);
                buf.put_u8(*stream_type as u8);
                buf.put_u16_le(*port);
                buf.put_slice(hostname.as_bytes());
            }
            PacketPayload::Data(data) => {
                buf.reserve(5 + data.len());
                buf.put_u8(0x02);
                buf.put_u32_le(self.stream_id);
                buf.put_slice(data);
            }
            PacketPayload::Continue { buffer_remaining } => {
                buf.reserve(9);
                buf.put_u8(0x03);
                buf.put_u32_le(self.stream_id);
                buf.put_u32_le(*buffer_remaining);
            }
            PacketPayload::Close { reason } => {
                buf.reserve(6);
                buf.put_u8(0x04);
                buf.put_u32_le(self.stream_id);
                buf.put_u8(*reason as u8);
            }
            PacketPayload::Info {
                major_version,
                minor_version,
                extensions,
            } => {
                let ext_len: usize = extensions.iter().map(|e| 5 + e.payload.len()).sum();
                buf.reserve(7 + ext_len);
                buf.put_u8(0x05);
                buf.put_u32_le(self.stream_id);
                buf.put_u8(*major_version);
                buf.put_u8(*minor_version);
                for ext in extensions {
                    buf.put_u8(ext.id);
                    buf.put_u32_le(ext.payload.len() as u32);
                    buf.put_slice(&ext.payload);
                }
            }
        }
        buf.freeze()
    }
}
