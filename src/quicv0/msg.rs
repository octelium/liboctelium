// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The messages of the QUICv0 init stream. A message consists of an 8-byte
//! header, i.e. the big-endian payload size followed by the big-endian message
//! type, and a protobuf-encoded payload of the octelium.api.main.quic.v0
//! package. The payloads are small enough to be encoded manually.

use zeroize::Zeroizing;

use crate::errors::{Error, Result};

pub const HDR_SIZE: usize = 8;
pub const MAX_PAYLOAD_SIZE: usize = 4096;

// MAX_ACCESS_TOKEN_LEN is the length of the largest access token that fits
// within an InitRequest message.
pub const MAX_ACCESS_TOKEN_LEN: usize = MAX_PAYLOAD_SIZE - 3;

pub const MSG_TYPE_INIT: u32 = 1;

pub const INIT_RESPONSE_TYPE_OK: u64 = 1;

const WIRE_TYPE_VARINT: u64 = 0;
const WIRE_TYPE_I64: u64 = 1;
const WIRE_TYPE_LEN: u64 = 2;
const WIRE_TYPE_I32: u64 = 5;

// encode_init_request encodes the InitRequest message, i.e.
// `message InitRequest { string accessToken = 1; }`, along with its header.
pub fn encode_init_request(access_token: &str) -> Result<Zeroizing<Vec<u8>>> {
    if access_token.is_empty() {
        return Err(Error::invalid_argument("The access token is not set"));
    }

    let mut payload = Zeroizing::new(Vec::with_capacity(access_token.len() + 8));
    put_varint(&mut payload, (1 << 3) | WIRE_TYPE_LEN);
    put_varint(&mut payload, access_token.len() as u64);
    payload.extend_from_slice(access_token.as_bytes());

    encode_msg(MSG_TYPE_INIT, &payload)
}

pub fn encode_msg(typ: u32, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if payload.is_empty() || payload.len() > MAX_PAYLOAD_SIZE {
        return Err(Error::invalid_argument(format!(
            "Invalid payload size: {}",
            payload.len()
        )));
    }

    let mut ret = Zeroizing::new(Vec::with_capacity(HDR_SIZE + payload.len()));
    ret.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    ret.extend_from_slice(&typ.to_be_bytes());
    ret.extend_from_slice(payload);

    Ok(ret)
}

// decode_header returns the message type and the payload size.
pub fn decode_header(hdr: &[u8; HDR_SIZE]) -> Result<(u32, usize)> {
    let payload_size = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let typ = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

    if typ == 0 {
        return Err(Error::transport("Invalid msg type"));
    }

    if payload_size == 0 || payload_size > MAX_PAYLOAD_SIZE {
        return Err(Error::transport(format!(
            "Invalid payload size: {payload_size}"
        )));
    }

    Ok((typ, payload_size))
}

// decode_init_response decodes the type of the InitResponse message, i.e.
// `message InitResponse { enum Type { UNKNOWN = 0; OK = 1; } Type type = 1; }`.
pub fn decode_init_response(payload: &[u8]) -> Result<u64> {
    let invalid_err = || Error::transport("Could not decode the init response");

    let mut ret = 0;
    let mut buf = payload;

    while !buf.is_empty() {
        let key = get_varint(&mut buf).ok_or_else(invalid_err)?;
        let field = key >> 3;
        let wire_type = key & 0x7;

        if field == 0 {
            return Err(invalid_err());
        }

        match wire_type {
            WIRE_TYPE_VARINT => {
                let val = get_varint(&mut buf).ok_or_else(invalid_err)?;
                if field == 1 {
                    ret = val;
                }
            }
            WIRE_TYPE_I64 => {
                buf = buf.get(8..).ok_or_else(invalid_err)?;
            }
            WIRE_TYPE_LEN => {
                let n = get_varint(&mut buf).ok_or_else(invalid_err)?;
                let n = usize::try_from(n).map_err(|_| invalid_err())?;
                buf = buf.get(n..).ok_or_else(invalid_err)?;
            }
            WIRE_TYPE_I32 => {
                buf = buf.get(4..).ok_or_else(invalid_err)?;
            }
            _ => return Err(invalid_err()),
        }
    }

    Ok(ret)
}

fn put_varint(buf: &mut Vec<u8>, mut val: u64) {
    while val >= 0x80 {
        buf.push((val as u8) | 0x80);
        val >>= 7;
    }
    buf.push(val as u8);
}

fn get_varint(buf: &mut &[u8]) -> Option<u64> {
    let mut ret: u64 = 0;

    for i in 0..10 {
        let b = *buf.get(i)?;
        if i == 9 && b > 1 {
            return None;
        }
        ret |= ((b & 0x7f) as u64) << (7 * i);
        if b < 0x80 {
            *buf = &buf[i + 1..];
            return Some(ret);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_varint() {
        for val in [0u64, 1, 127, 128, 300, 16384, u32::MAX as u64, u64::MAX] {
            let mut buf = Vec::new();
            put_varint(&mut buf, val);
            let mut b = &buf[..];
            assert_eq!(get_varint(&mut b), Some(val));
            assert!(b.is_empty());
        }

        assert_eq!(get_varint(&mut &[0x80u8][..]), None);
        assert_eq!(get_varint(&mut &[0xffu8; 11][..]), None);

        let mut overflow = [0xffu8; 10];
        overflow[9] = 0x02;
        assert_eq!(get_varint(&mut &overflow[..]), None);
    }

    #[test]
    fn test_encode_init_request() {
        let ret = encode_init_request("abc").unwrap();
        assert_eq!(
            &ret[..],
            &[0, 0, 0, 5, 0, 0, 0, 1, 0x0a, 0x03, b'a', b'b', b'c']
        );

        let token = "x".repeat(300);
        let ret = encode_init_request(&token).unwrap();
        assert_eq!(&ret[..4], &(303u32).to_be_bytes());
        assert_eq!(&ret[8..11], &[0x0a, 0xac, 0x02]);
        assert_eq!(&ret[11..], token.as_bytes());

        assert!(encode_init_request("").is_err());
        assert!(encode_init_request(&"x".repeat(MAX_ACCESS_TOKEN_LEN)).is_ok());
        assert!(encode_init_request(&"x".repeat(MAX_ACCESS_TOKEN_LEN + 1)).is_err());
    }

    #[test]
    fn test_decode_header() {
        assert_eq!(decode_header(&[0, 0, 0, 2, 0, 0, 0, 1]).unwrap(), (1, 2));
        assert!(decode_header(&[0, 0, 0, 2, 0, 0, 0, 0]).is_err());
        assert!(decode_header(&[0, 0, 0, 0, 0, 0, 0, 1]).is_err());
        assert!(decode_header(&[0, 0, 0x10, 1, 0, 0, 0, 1]).is_err());
    }

    #[test]
    fn test_decode_init_response() {
        assert_eq!(
            decode_init_response(&[0x08, 0x01]).unwrap(),
            INIT_RESPONSE_TYPE_OK
        );
        assert_eq!(decode_init_response(&[]).unwrap(), 0);
        assert_eq!(
            decode_init_response(&[0x12, 0x02, 0xff, 0xff, 0x08, 0x01, 0x1d, 1, 2, 3, 4]).unwrap(),
            INIT_RESPONSE_TYPE_OK
        );
        assert!(decode_init_response(&[0x08]).is_err());
        assert!(decode_init_response(&[0x12, 0x05, 0x01]).is_err());
        assert!(decode_init_response(&[0x0b]).is_err());
        assert!(decode_init_response(&[0x00, 0x01]).is_err());
    }
}
