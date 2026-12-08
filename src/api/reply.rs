use std::collections::BTreeMap;
use std::io::{self, Read};

pub type Row = BTreeMap<String, String>;

const WORD_BYTES: usize = 1024 * 1024;
const SENTENCE_BYTES: usize = 2 * 1024 * 1024;
const REPLY_BYTES: usize = 16 * 1024 * 1024;
const SENTENCE_WORDS: usize = 4096;
const REPLY_WORDS: usize = 256 * 1024;
const ROWS: usize = 65_536;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn read_len(r: &mut impl Read) -> io::Result<(usize, usize)> {
    let mut first = [0];
    r.read_exact(&mut first)?;
    let (head, extra) = match first[0] {
        b @ 0..=0x7f => return Ok((usize::from(b), 1)),
        b @ 0x80..=0xbf => (b & 0x3f, 1),
        b @ 0xc0..=0xdf => (b & 0x1f, 2),
        b @ 0xe0..=0xef => (b & 0x0f, 3),
        0xf0 => (0, 4),
        _ => return Err(invalid("invalid API word length prefix")),
    };
    let mut rest = [0; 4];
    r.read_exact(&mut rest[..extra])?;
    let len = rest[..extra]
        .iter()
        .fold(u32::from(head), |n, &b| (n << 8) | u32::from(b));
    if len < [0, 0x80, 0x4000, 0x20_0000, 0x1000_0000][extra] {
        return Err(invalid("noncanonical API word length"));
    }
    Ok((len as usize, extra + 1))
}

pub(super) struct Budget {
    bytes: usize,
    words: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            bytes: REPLY_BYTES,
            words: REPLY_WORDS,
        }
    }
}

pub(super) fn read_sentence(
    reader: &mut impl Read,
    budget: &mut Budget,
) -> io::Result<Vec<String>> {
    let mut remaining = SENTENCE_BYTES;
    let mut words = Vec::new();
    loop {
        let (len, prefix) = read_len(reader)?;
        if len > WORD_BYTES {
            return Err(invalid("API word exceeds byte limit"));
        }
        let size = len + prefix;
        remaining = remaining
            .checked_sub(size)
            .ok_or_else(|| invalid("API sentence exceeds byte limit"))?;
        budget.bytes = budget
            .bytes
            .checked_sub(size)
            .ok_or_else(|| invalid("API reply exceeds byte limit"))?;
        if len == 0 {
            return Ok(words);
        }
        if words.len() == SENTENCE_WORDS {
            return Err(invalid("too many words in API sentence"));
        }
        budget.words = budget
            .words
            .checked_sub(1)
            .ok_or_else(|| invalid("too many words in API reply"))?;
        let mut word = vec![0; len];
        reader.read_exact(&mut word)?;
        words.push(String::from_utf8_lossy(&word).into_owned());
    }
}

// A trap followed by !done completes the command and leaves the stream synchronized.
pub enum Reply {
    Rows(Vec<Row>),
    Trap(String),
}

pub fn read_reply(reader: &mut impl Read) -> io::Result<Reply> {
    let mut budget = Budget::default();
    let mut rows = Vec::new();
    let mut trap = None;
    loop {
        let sentence = read_sentence(reader, &mut budget)?;
        let Some((kind, attrs)) = sentence.split_first() else {
            continue;
        };
        let row: Row = attrs
            .iter()
            .filter_map(|w| w.strip_prefix('=')?.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        match kind.as_str() {
            "!trap" => {
                trap = Some(
                    row.get("message")
                        .cloned()
                        .unwrap_or_else(|| "command failed".into()),
                )
            }
            "!fatal" => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    attrs
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "connection closed by router".into()),
                ))
            }
            "!done" | "!re" => {
                if kind == "!re" || !row.is_empty() {
                    if rows.len() == ROWS {
                        return Err(invalid("API reply exceeds row limit"));
                    }
                    rows.push(row);
                }
                if kind == "!done" {
                    return Ok(match trap {
                        Some(message) => Reply::Trap(message),
                        None => Reply::Rows(rows),
                    });
                }
            }
            _ => {} // !empty and future reply kinds still consume the reply budget
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::encode_len;

    #[test]
    fn length_codec() {
        for n in [
            0,
            1,
            0x7f,
            0x80,
            0x3fff,
            0x4000,
            0x1f_ffff,
            0x20_0000,
            0x0fff_ffff,
            0x1000_0000,
        ] {
            let bytes = encode_len(n);
            assert_eq!(read_len(&mut &bytes[..]).unwrap(), (n, bytes.len()));
        }
    }

    #[test]
    fn validates_framing_before_payload() {
        for data in [&[0xf1][..], &[0xff], &[0x80, 0], &[0xc0], &[1], &[1, b'x']] {
            assert!(read_sentence(&mut &data[..], &mut Budget::default()).is_err());
        }
        let length = encode_len(WORD_BYTES + 1);
        assert_eq!(
            read_sentence(&mut &length[..], &mut Budget::default())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn bounds_sentence_bytes_and_total_rows() {
        let mut sentence = encode_len(WORD_BYTES);
        sentence.resize(sentence.len() + WORD_BYTES, b'x');
        sentence.extend(encode_len(WORD_BYTES));
        assert_eq!(
            read_sentence(&mut &sentence[..], &mut Budget::default())
                .unwrap_err()
                .to_string(),
            "API sentence exceeds byte limit"
        );
        let mut rows = b"\x03!re\0".repeat(ROWS);
        rows.extend_from_slice(b"\x05!done\0");
        assert!(matches!(read_reply(&mut &rows[..]), Ok(Reply::Rows(v)) if v.len() == ROWS));
        rows.truncate(rows.len() - 7);
        rows.extend_from_slice(b"\x05!done\x04=a=b\0");
        assert!(
            matches!(read_reply(&mut &rows[..]), Err(e) if e.to_string() == "API reply exceeds row limit")
        );
    }

    #[test]
    fn counts_prefixes_terminators_and_words() {
        let data = [1, b'x', 0];
        let mut exact = Budget { bytes: 3, words: 1 };
        assert_eq!(read_sentence(&mut &data[..], &mut exact).unwrap(), ["x"]);
        assert_eq!(exact.bytes, 0);
        for mut short in [Budget { bytes: 2, words: 1 }, Budget { bytes: 3, words: 0 }] {
            assert!(read_sentence(&mut &data[..], &mut short).is_err());
        }
        let mut words = [1, b'x'].repeat(SENTENCE_WORDS + 1);
        words.push(0);
        assert!(read_sentence(&mut &words[..], &mut Budget::default()).is_err());
    }
}
