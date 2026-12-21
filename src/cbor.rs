//! A strict, bounded decoder for the CBOR that WebAuthn carries: the attestation object, the
//! credential public key (a COSE key) and the authenticator's extension outputs.
//!
//! It decodes only what WebAuthn uses: integers, byte and text strings, arrays, maps, `true`,
//! `false` and `null`. It refuses tags, floats, `undefined`, indefinite lengths, duplicate map
//! keys, invalid UTF-8 and nesting deeper than [`MAX_DEPTH`]. Every length is checked against the
//! bytes that remain before anything is allocated, so a short input can't ask for a large buffer.
//! Integers and lengths must be in their shortest form, as the CTAP2 canonical encoding that
//! WebAuthn requires (§2.4: decoders SHOULD reject CBOR not in that form). The order of map keys
//! is not checked.

use crate::error::{Error, Result};

/// How deeply arrays and maps may nest.
pub const MAX_DEPTH: usize = 16;

/// A decoded CBOR value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// An unsigned integer (major type 0).
    Unsigned(u64),
    /// A negative integer (major type 1): the value is `-1 - n`.
    Negative(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// A map, in the order its entries were encoded. No key appears twice.
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl Value {
    /// The value as an integer, if it is one.
    pub fn as_int(&self) -> Option<i128> {
        match self {
            Value::Unsigned(n) => Some(*n as i128),
            Value::Negative(n) => Some(-1 - *n as i128),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }

    /// The entry of a map under an integer key.
    pub fn get_int(&self, key: i64) -> Option<&Value> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k.as_int() == Some(key as i128))
            .map(|(_, v)| v)
    }

    /// The entry of a map under a text key.
    pub fn get_text(&self, key: &str) -> Option<&Value> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v)
    }
}

/// Decodes one value that fills `bytes` exactly.
pub fn decode(bytes: &[u8]) -> Result<Value> {
    let (value, used) = decode_prefix(bytes)?;
    if used != bytes.len() {
        return Err(Error::Cbor("bytes follow the value"));
    }
    Ok(value)
}

/// Decodes one value from the start of `bytes`. Gives the value and how many bytes it took.
pub fn decode_prefix(bytes: &[u8]) -> Result<(Value, usize)> {
    let mut reader = Reader { bytes, at: 0 };
    let value = reader.value(0)?;
    Ok((value, reader.at))
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(Error::Cbor("the input ends inside a value"));
        }
        let out = &self.bytes[self.at..self.at + n];
        self.at += n;
        Ok(out)
    }

    /// The argument of a head: the additional information, or the integer that follows it.
    fn argument(&mut self, info: u8) -> Result<u64> {
        let n = match info {
            0..=23 => return Ok(info as u64),
            24 => self.take(1)?[0] as u64,
            25 => u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64,
            26 => u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64,
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap()),
            31 => return Err(Error::Cbor("indefinite lengths are not allowed")),
            _ => return Err(Error::Cbor("reserved additional information")),
        };
        // The smallest value each size may hold: anything less fits a shorter head.
        let least = match info {
            24 => 24,
            25 => 0x100,
            26 => 0x1_0000,
            _ => 0x1_0000_0000,
        };
        if n < least {
            return Err(Error::Cbor("a number is not in its shortest form"));
        }
        Ok(n)
    }

    /// A length, which can't exceed the bytes left: every byte or item takes at least one byte.
    fn length(&mut self, info: u8) -> Result<usize> {
        let n = self.argument(info)?;
        if n > self.remaining() as u64 {
            return Err(Error::Cbor("a length runs past the end of the input"));
        }
        Ok(n as usize)
    }

    fn value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(Error::Cbor("nested too deeply"));
        }
        let head = self.take(1)?[0];
        let (major, info) = (head >> 5, head & 0x1f);
        Ok(match major {
            0 => Value::Unsigned(self.argument(info)?),
            1 => Value::Negative(self.argument(info)?),
            2 => {
                let n = self.length(info)?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            3 => {
                let n = self.length(info)?;
                let text = std::str::from_utf8(self.take(n)?)
                    .map_err(|_| Error::Cbor("a text string is not UTF-8"))?;
                Value::Text(text.to_string())
            }
            4 => {
                let n = self.length(info)?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Value::Array(items)
            }
            5 => {
                let n = self.length(info)?;
                let mut entries: Vec<(Value, Value)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let key = self.value(depth + 1)?;
                    if entries.iter().any(|(k, _)| *k == key) {
                        return Err(Error::Cbor("a map has a key twice"));
                    }
                    let value = self.value(depth + 1)?;
                    entries.push((key, value));
                }
                Value::Map(entries)
            }
            6 => return Err(Error::Cbor("tags are not allowed")),
            _ => match info {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                22 => Value::Null,
                _ => {
                    return Err(Error::Cbor(
                        "only true, false and null are allowed as simple values",
                    ))
                }
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_cose_key_shape() {
        // {1: 2, 3: -7, -1: 1, -2: h'0102'}
        let bytes = [
            0xa4, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x42, 0x01, 0x02,
        ];
        let value = decode(&bytes).unwrap();
        assert_eq!(value.get_int(1).unwrap().as_int(), Some(2));
        assert_eq!(value.get_int(3).unwrap().as_int(), Some(-7));
        assert_eq!(value.get_int(-1).unwrap().as_int(), Some(1));
        assert_eq!(value.get_int(-2).unwrap().as_bytes(), Some(&[1u8, 2][..]));
    }

    #[test]
    fn a_prefix_says_how_much_it_used() {
        let (value, used) = decode_prefix(&[0x41, 0x07, 0xff, 0xff]).unwrap();
        assert_eq!(value, Value::Bytes(vec![7]));
        assert_eq!(used, 2);
        assert!(decode(&[0x41, 0x07, 0xff]).is_err());
    }

    #[test]
    fn refuses_what_webauthn_never_sends() {
        let refused: &[&[u8]] = &[
            &[0x5f, 0x41, 0x00, 0xff],       // indefinite byte string
            &[0xc0, 0x60],                   // a tag
            &[0xf9, 0x3c, 0x00],             // a half float
            &[0xf7],                         // undefined
            &[0xa2, 0x01, 0x01, 0x01, 0x02], // a duplicate key
            &[0x62, 0xff, 0xfe],             // text that is not UTF-8
            &[0x5a, 0xff, 0xff, 0xff, 0xff], // a length past the end
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // a huge array
            &[0x1c],                         // reserved additional information
            &[0x18, 0x17],                   // 23 in two bytes
            &[0x39, 0x00, 0xff],             // -256 in three bytes
            &[0x5a, 0x00, 0x00, 0x00, 0x01, 0x00], // a one-byte length in five bytes
            &[],                             // nothing
        ];
        for bytes in refused {
            assert!(decode(bytes).is_err(), "{bytes:02x?}");
        }
    }

    #[test]
    fn refuses_deep_nesting() {
        let mut bytes = vec![0x81; MAX_DEPTH + 1];
        bytes.push(0x00);
        assert!(decode(&bytes).is_err());
        let mut fine = vec![0x81; MAX_DEPTH];
        fine.push(0x00);
        assert!(decode(&fine).is_ok());
    }
}
