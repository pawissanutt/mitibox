use thiserror::Error;

use crate::error::{ApiError, ErrorCode};

/// Fixed binary header size in bytes:
/// `[payload_len: u32 BE][frame_type: u8][stream_id: u32 BE]`.
pub const FRAME_HEADER_LEN: usize = 9;

/// Stream ID reserved for JSON control RPC frames.
pub const CONTROL_STREAM_ID: u32 = 0;

/// Maximum permitted frame payload size (256 KiB).
pub const MAX_FRAME_PAYLOAD_BYTES: u32 = 256 * 1024;

/// Discriminant for wire frames on the private Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    /// UTF-8 JSON control message on `CONTROL_STREAM_ID` (0).
    ControlJson = 0x01,
    /// Raw binary stream chunk on a non-zero `stream_id`.
    StreamData = 0x02,
    /// Half-close (EOF) for the sender's write direction on a non-zero `stream_id` (0-byte payload).
    StreamHalfClose = 0x03,
    /// Explicit stream cancellation / abort on a non-zero `stream_id` (optional UTF-8 JSON `ApiError`).
    StreamReset = 0x04,
    /// Credit-based flow control increment on a non-zero `stream_id` (4-byte big-endian `u32` bytes).
    StreamWindowUpdate = 0x05,
}

impl FrameType {
    pub fn from_u8(byte: u8) -> Result<Self, FrameError> {
        match byte {
            0x01 => Ok(Self::ControlJson),
            0x02 => Ok(Self::StreamData),
            0x03 => Ok(Self::StreamHalfClose),
            0x04 => Ok(Self::StreamReset),
            0x05 => Ok(Self::StreamWindowUpdate),
            other => Err(FrameError::UnknownFrameType(other)),
        }
    }
}

/// Configurable limits for frame decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLimits {
    pub max_payload_bytes: u32,
}

impl Default for FrameLimits {
    fn default() -> Self {
        Self {
            max_payload_bytes: MAX_FRAME_PAYLOAD_BYTES,
        }
    }
}

/// Decoded 9-byte frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub payload_len: u32,
    pub frame_type: FrameType,
    pub stream_id: u32,
}

impl FrameHeader {
    pub fn encode(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut buf = [0u8; FRAME_HEADER_LEN];
        buf[0..4].copy_from_slice(&self.payload_len.to_be_bytes());
        buf[4] = self.frame_type as u8;
        buf[5..9].copy_from_slice(&self.stream_id.to_be_bytes());
        buf
    }

    pub fn decode(buf: &[u8; FRAME_HEADER_LEN], limits: FrameLimits) -> Result<Self, FrameError> {
        let payload_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let frame_type = FrameType::from_u8(buf[4])?;
        let stream_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);

        if payload_len > limits.max_payload_bytes {
            return Err(FrameError::PayloadTooLarge {
                len: payload_len,
                max: limits.max_payload_bytes,
            });
        }

        // Enforce structural invariants per frame type before allocating payload memory.
        match frame_type {
            FrameType::ControlJson => {
                if stream_id != CONTROL_STREAM_ID {
                    return Err(FrameError::InvalidStreamId {
                        frame_type,
                        stream_id,
                    });
                }
                if payload_len == 0 {
                    return Err(FrameError::InvalidPayloadLength {
                        frame_type,
                        expected: "non-empty JSON payload",
                        actual: 0,
                    });
                }
            }
            FrameType::StreamData => {
                if stream_id == CONTROL_STREAM_ID {
                    return Err(FrameError::InvalidStreamId {
                        frame_type,
                        stream_id,
                    });
                }
            }
            FrameType::StreamHalfClose => {
                if stream_id == CONTROL_STREAM_ID {
                    return Err(FrameError::InvalidStreamId {
                        frame_type,
                        stream_id,
                    });
                }
                if payload_len != 0 {
                    return Err(FrameError::InvalidPayloadLength {
                        frame_type,
                        expected: "0 bytes",
                        actual: payload_len,
                    });
                }
            }
            FrameType::StreamReset => {
                if stream_id == CONTROL_STREAM_ID {
                    return Err(FrameError::InvalidStreamId {
                        frame_type,
                        stream_id,
                    });
                }
            }
            FrameType::StreamWindowUpdate => {
                if stream_id == CONTROL_STREAM_ID {
                    return Err(FrameError::InvalidStreamId {
                        frame_type,
                        stream_id,
                    });
                }
                if payload_len != 4 {
                    return Err(FrameError::InvalidPayloadLength {
                        frame_type,
                        expected: "4 bytes (u32 BE credit increment)",
                        actual: payload_len,
                    });
                }
            }
        }

        Ok(Self {
            payload_len,
            frame_type,
            stream_id,
        })
    }
}

/// Complete framed wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: FrameType,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn control_json<T: serde::Serialize>(value: &T) -> Result<Self, FrameError> {
        let payload = serde_json::to_vec(value).map_err(|e| FrameError::Json(e.to_string()))?;
        if payload.len() > MAX_FRAME_PAYLOAD_BYTES as usize {
            return Err(FrameError::PayloadTooLarge {
                len: payload.len() as u32,
                max: MAX_FRAME_PAYLOAD_BYTES,
            });
        }
        Ok(Self {
            frame_type: FrameType::ControlJson,
            stream_id: CONTROL_STREAM_ID,
            payload,
        })
    }

    pub fn stream_data(stream_id: u32, payload: Vec<u8>) -> Result<Self, FrameError> {
        if stream_id == CONTROL_STREAM_ID {
            return Err(FrameError::InvalidStreamId {
                frame_type: FrameType::StreamData,
                stream_id,
            });
        }
        if payload.len() > MAX_FRAME_PAYLOAD_BYTES as usize {
            return Err(FrameError::PayloadTooLarge {
                len: payload.len() as u32,
                max: MAX_FRAME_PAYLOAD_BYTES,
            });
        }
        Ok(Self {
            frame_type: FrameType::StreamData,
            stream_id,
            payload,
        })
    }

    pub fn stream_half_close(stream_id: u32) -> Result<Self, FrameError> {
        if stream_id == CONTROL_STREAM_ID {
            return Err(FrameError::InvalidStreamId {
                frame_type: FrameType::StreamHalfClose,
                stream_id,
            });
        }
        Ok(Self {
            frame_type: FrameType::StreamHalfClose,
            stream_id,
            payload: Vec::new(),
        })
    }

    pub fn stream_reset(stream_id: u32, error: Option<&ApiError>) -> Result<Self, FrameError> {
        if stream_id == CONTROL_STREAM_ID {
            return Err(FrameError::InvalidStreamId {
                frame_type: FrameType::StreamReset,
                stream_id,
            });
        }
        let payload = match error {
            Some(err) => serde_json::to_vec(err).map_err(|e| FrameError::Json(e.to_string()))?,
            None => Vec::new(),
        };
        Ok(Self {
            frame_type: FrameType::StreamReset,
            stream_id,
            payload,
        })
    }

    pub fn stream_window_update(stream_id: u32, credit_bytes: u32) -> Result<Self, FrameError> {
        if stream_id == CONTROL_STREAM_ID {
            return Err(FrameError::InvalidStreamId {
                frame_type: FrameType::StreamWindowUpdate,
                stream_id,
            });
        }
        if credit_bytes == 0 {
            return Err(FrameError::InvalidPayloadLength {
                frame_type: FrameType::StreamWindowUpdate,
                expected: "non-zero window credit increment",
                actual: 0,
            });
        }
        Ok(Self {
            frame_type: FrameType::StreamWindowUpdate,
            stream_id,
            payload: credit_bytes.to_be_bytes().to_vec(),
        })
    }

    pub fn window_credit(&self) -> Result<u32, FrameError> {
        if self.frame_type != FrameType::StreamWindowUpdate || self.payload.len() != 4 {
            return Err(FrameError::InvalidPayloadLength {
                frame_type: self.frame_type,
                expected: "4 bytes for StreamWindowUpdate",
                actual: self.payload.len() as u32,
            });
        }
        let credit = u32::from_be_bytes([
            self.payload[0],
            self.payload[1],
            self.payload[2],
            self.payload[3],
        ]);
        if credit == 0 {
            return Err(FrameError::InvalidPayloadLength {
                frame_type: FrameType::StreamWindowUpdate,
                expected: "non-zero window credit increment",
                actual: 0,
            });
        }
        Ok(credit)
    }

    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        if self.payload.len() > MAX_FRAME_PAYLOAD_BYTES as usize {
            return Err(FrameError::PayloadTooLarge {
                len: self.payload.len() as u32,
                max: MAX_FRAME_PAYLOAD_BYTES,
            });
        }
        let header = FrameHeader {
            payload_len: self.payload.len() as u32,
            frame_type: self.frame_type,
            stream_id: self.stream_id,
        };
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&header.encode());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode_slice(bytes: &[u8], limits: FrameLimits) -> Result<(Self, usize), FrameError> {
        if bytes.len() < FRAME_HEADER_LEN {
            return Err(FrameError::UnexpectedEof);
        }
        let header_bytes: [u8; FRAME_HEADER_LEN] = bytes[..FRAME_HEADER_LEN]
            .try_into()
            .expect("slice length checked");
        let header = FrameHeader::decode(&header_bytes, limits)?;
        let total = FRAME_HEADER_LEN + header.payload_len as usize;
        if bytes.len() < total {
            return Err(FrameError::UnexpectedEof);
        }
        let payload = bytes[FRAME_HEADER_LEN..total].to_vec();
        if header.frame_type == FrameType::StreamWindowUpdate {
            let credit = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if credit == 0 {
                return Err(FrameError::InvalidPayloadLength {
                    frame_type: FrameType::StreamWindowUpdate,
                    expected: "non-zero window credit increment",
                    actual: 0,
                });
            }
        }
        Ok((
            Self {
                frame_type: header.frame_type,
                stream_id: header.stream_id,
                payload,
            },
            total,
        ))
    }
}

/// Errors encountered when framing or parsing wire frames.
#[derive(Debug, Error)]
pub enum FrameError {
    #[error("frame payload length {len} exceeds maximum {max} bytes")]
    PayloadTooLarge { len: u32, max: u32 },

    #[error("unknown frame type byte 0x{0:02x}")]
    UnknownFrameType(u8),

    #[error("invalid stream_id {stream_id} for frame type {frame_type:?}")]
    InvalidStreamId {
        frame_type: FrameType,
        stream_id: u32,
    },

    #[error("invalid payload length {actual} for {frame_type:?}: expected {expected}")]
    InvalidPayloadLength {
        frame_type: FrameType,
        expected: &'static str,
        actual: u32,
    },

    #[error("unexpected end of stream while reading frame")]
    UnexpectedEof,

    #[error("invalid JSON payload: {0}")]
    Json(String),

    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl FrameError {
    pub fn to_api_error(&self) -> ApiError {
        match self {
            Self::PayloadTooLarge { .. } => ApiError::new(ErrorCode::FrameTooLarge, self.to_string()),
            Self::UnknownFrameType(_)
            | Self::InvalidStreamId { .. }
            | Self::InvalidPayloadLength { .. }
            | Self::UnexpectedEof
            | Self::Json(_) => ApiError::new(ErrorCode::MalformedFrame, self.to_string()),
            Self::Io(err) => ApiError::new(ErrorCode::Internal, format!("transport error: {err}")),
        }
    }
}

#[cfg(feature = "async-io")]
pub mod async_io {
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use super::{Frame, FrameError, FrameHeader, FrameLimits, FrameType, FRAME_HEADER_LEN};

    /// Read a single bounded frame from an async stream.
    ///
    /// Returns `Ok(None)` only on a clean EOF before any header bytes are read.
    pub async fn read_frame<R: AsyncRead + Unpin>(
        reader: &mut R,
        limits: FrameLimits,
    ) -> Result<Option<Frame>, FrameError> {
        let mut header_buf = [0u8; FRAME_HEADER_LEN];
        let first = reader.read(&mut header_buf[..1]).await?;
        if first == 0 {
            return Ok(None);
        }
        if let Err(err) = reader.read_exact(&mut header_buf[1..]).await {
            return if err.kind() == std::io::ErrorKind::UnexpectedEof {
                Err(FrameError::UnexpectedEof)
            } else {
                Err(FrameError::Io(err))
            };
        }

        let header = FrameHeader::decode(&header_buf, limits)?;
        let mut payload = vec![0u8; header.payload_len as usize];
        if !payload.is_empty() {
            if let Err(err) = reader.read_exact(&mut payload).await {
                return if err.kind() == std::io::ErrorKind::UnexpectedEof {
                    Err(FrameError::UnexpectedEof)
                } else {
                    Err(FrameError::Io(err))
                };
            }
        }

        if header.frame_type == FrameType::StreamWindowUpdate {
            let credit = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if credit == 0 {
                return Err(FrameError::InvalidPayloadLength {
                    frame_type: FrameType::StreamWindowUpdate,
                    expected: "non-zero window credit increment",
                    actual: 0,
                });
            }
        }

        Ok(Some(Frame {
            frame_type: header.frame_type,
            stream_id: header.stream_id,
            payload,
        }))
    }

    /// Write a single frame and flush the stream.
    pub async fn write_frame<W: AsyncWrite + Unpin>(
        writer: &mut W,
        frame: &Frame,
    ) -> Result<(), FrameError> {
        let encoded = frame.encode()?;
        writer.write_all(&encoded).await?;
        writer.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_control_and_stream_frames() {
        let f = Frame::control_json(&serde_json::json!({"ok": true})).unwrap();
        let bytes = f.encode().unwrap();
        let (decoded, consumed) = Frame::decode_slice(&bytes, FrameLimits::default()).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(decoded, f);

        let w = Frame::stream_window_update(7, 4096).unwrap();
        let w_bytes = w.encode().unwrap();
        let (w_dec, _) = Frame::decode_slice(&w_bytes, FrameLimits::default()).unwrap();
        assert_eq!(w_dec.window_credit().unwrap(), 4096);
    }

    #[test]
    fn rejects_oversized_and_malformed_headers() {
        let mut oversized = [0u8; FRAME_HEADER_LEN];
        oversized[0..4].copy_from_slice(&(MAX_FRAME_PAYLOAD_BYTES + 1).to_be_bytes());
        oversized[4] = FrameType::ControlJson as u8;
        let err = FrameHeader::decode(&oversized, FrameLimits::default()).unwrap_err();
        assert!(matches!(err, FrameError::PayloadTooLarge { .. }));
        assert_eq!(err.to_api_error().code, ErrorCode::FrameTooLarge);

        let mut bad_type = [0u8; FRAME_HEADER_LEN];
        bad_type[0..4].copy_from_slice(&4u32.to_be_bytes());
        bad_type[4] = 0xFF;
        let err = FrameHeader::decode(&bad_type, FrameLimits::default()).unwrap_err();
        assert!(matches!(err, FrameError::UnknownFrameType(0xFF)));
        assert_eq!(err.to_api_error().code, ErrorCode::MalformedFrame);

        // Control frame on non-zero stream_id is invalid
        let mut bad_stream = [0u8; FRAME_HEADER_LEN];
        bad_stream[0..4].copy_from_slice(&2u32.to_be_bytes());
        bad_stream[4] = FrameType::ControlJson as u8;
        bad_stream[5..9].copy_from_slice(&1u32.to_be_bytes());
        let err = FrameHeader::decode(&bad_stream, FrameLimits::default()).unwrap_err();
        assert!(matches!(err, FrameError::InvalidStreamId { .. }));
    }
}
