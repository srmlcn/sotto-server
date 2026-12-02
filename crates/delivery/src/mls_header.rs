//! Just enough of the MLS wire format (RFC 9420 §6) to read what every MLS message
//! shows in the clear: which kind of message it is and, for a `PrivateMessage`, its
//! group, epoch and content type. Nothing is decrypted; the server holds no keys.
//!
//! The server needs this for one job: a group can move to its next epoch only once, so
//! when two members commit at the same time, the first commit for an epoch wins and the
//! other sender is told to process it and try again.

/// Group IDs of multi-person groups start with this (set by sotto-mls); any other
/// group is a direct message.
pub const GROUP_ID_PREFIX: &[u8] = b"sotto/group/v1:";

/// What the server can tell about a payload without any keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A Welcome: someone being added to a group. Its group is encrypted.
    Welcome,
    /// A message inside a group. `commit` is true for a commit, which moves the group
    /// from `epoch` to the next one.
    Group {
        group: Vec<u8>,
        epoch: u64,
        commit: bool,
    },
}

const MLS10: u16 = 1;
const WIRE_PRIVATE: u16 = 2;
const WIRE_WELCOME: u16 = 3;
const CONTENT_COMMIT: u8 = 3;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|b| u64::from_be_bytes(b.try_into().expect("8 bytes")))
    }
    /// A variable-length vector: a QUIC-style varint length, then that many bytes.
    fn vector(&mut self) -> Option<&'a [u8]> {
        let first = self.u8()?;
        let len = match first >> 6 {
            0 => u64::from(first & 0x3f),
            1 => u64::from(first & 0x3f) << 8 | u64::from(self.u8()?),
            2 => {
                let rest = self.take(3)?;
                u64::from(first & 0x3f) << 24
                    | u64::from(rest[0]) << 16
                    | u64::from(rest[1]) << 8
                    | u64::from(rest[2])
            }
            _ => return None,
        };
        self.take(usize::try_from(len).ok()?)
    }
}

/// Reads the clear header of an MLS message. Only the two kinds Sotto clients send are
/// recognised: `PrivateMessage` (clients never send plaintext group messages) and
/// `Welcome`. Anything else is `None` and is refused.
pub fn parse(bytes: &[u8]) -> Option<Kind> {
    let mut r = Reader(bytes);
    if r.u16()? != MLS10 {
        return None;
    }
    match r.u16()? {
        WIRE_WELCOME => Some(Kind::Welcome),
        WIRE_PRIVATE => {
            let group = r.vector()?.to_vec();
            let epoch = r.u64()?;
            let content_type = r.u8()?;
            Some(Kind::Group {
                group,
                epoch,
                commit: content_type == CONTENT_COMMIT,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private(group: &[u8], epoch: u64, content: u8) -> Vec<u8> {
        let mut b = vec![0, 1, 0, 2, group.len() as u8];
        b.extend_from_slice(group);
        b.extend_from_slice(&epoch.to_be_bytes());
        b.push(content);
        b.extend_from_slice(&[0; 20]);
        b
    }

    #[test]
    fn reads_private_messages_and_welcomes() {
        assert_eq!(
            parse(&private(b"g1", 7, 3)),
            Some(Kind::Group {
                group: b"g1".to_vec(),
                epoch: 7,
                commit: true
            })
        );
        assert_eq!(
            parse(&private(b"g1", 7, 1)),
            Some(Kind::Group {
                group: b"g1".to_vec(),
                epoch: 7,
                commit: false
            })
        );
        assert_eq!(parse(&[0, 1, 0, 3, 9, 9]), Some(Kind::Welcome));
    }

    #[test]
    fn refuses_public_messages_other_versions_and_truncation() {
        assert_eq!(parse(&[0, 1, 0, 1, 0]), None);
        assert_eq!(parse(&[0, 2, 0, 3]), None);
        assert_eq!(parse(&[0, 1, 0, 2, 5, 1]), None);
        assert_eq!(parse(&[0, 1]), None);
    }

    #[test]
    fn two_byte_lengths() {
        let group = vec![7u8; 300];
        let mut b = vec![0, 1, 0, 2, 0x40 | (300 >> 8) as u8, (300 & 0xff) as u8];
        b.extend_from_slice(&group);
        b.extend_from_slice(&1u64.to_be_bytes());
        b.push(1);
        assert!(matches!(parse(&b), Some(Kind::Group { group: g, .. }) if g == group));
    }
}
