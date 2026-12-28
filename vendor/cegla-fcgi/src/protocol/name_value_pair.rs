pub struct NameValuePair {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl NameValuePair {
    pub fn from_slices(name: &[u8], value: &[u8]) -> Self {
        Self {
            name: name.to_vec(),
            value: value.to_vec(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let name_length = self.name.len();
        let value_length = self.value.len();

        let mut name_value_pair = Vec::with_capacity(
            if name_length < 128 { 1 } else { 4 }
                + if value_length < 128 { 1 } else { 4 }
                + name_length
                + value_length,
        );

        if name_length < 128 {
            name_value_pair.extend_from_slice(&(name_length as u8).to_be_bytes());
        } else {
            name_value_pair.extend_from_slice(&((name_length as u32) | 0x80000000).to_be_bytes());
        }

        if value_length < 128 {
            name_value_pair.extend_from_slice(&(value_length as u8).to_be_bytes());
        } else {
            name_value_pair.extend_from_slice(&((value_length as u32) | 0x80000000).to_be_bytes());
        }

        name_value_pair.extend_from_slice(&self.name);
        name_value_pair.extend_from_slice(&self.value);

        name_value_pair
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_short_name_and_value() {
        let name_value = NameValuePair::from_slices(b"HOST", b"localhost");
        let expected = vec![
            0x04, 0x09, b'H', b'O', b'S', b'T', b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's',
            b't',
        ];
        assert_eq!(name_value.encode(), expected);
    }

    #[test]
    fn test_long_name_and_value() {
        let name = vec![b'N'; 130];
        let value = vec![b'V'; 135];
        let name_value = NameValuePair::from_slices(&name, &value);
        let mut expected = vec![0x80, 0x00, 0x00, 0x82, 0x80, 0x00, 0x00, 0x87];
        expected.extend_from_slice(&name);
        expected.extend_from_slice(&value);
        assert_eq!(name_value.encode(), expected);
    }

    #[test]
    fn test_empty_name_and_value() {
        let name_value = NameValuePair::from_slices(b"", b"");
        let expected = vec![0x00, 0x00];
        assert_eq!(name_value.encode(), expected);
    }

    #[test]
    fn test_name_length_127() {
        let name_value = NameValuePair::from_slices(&[b'a'; 127], b"value");
        let mut expected = vec![0x7f, 0x05];
        expected.extend_from_slice(&[b'a'; 127]);
        expected.extend_from_slice(b"value");
        assert_eq!(name_value.encode(), expected);
    }

    #[test]
    fn test_value_length_127() {
        let name_value = NameValuePair::from_slices(b"name", &[b'b'; 127]);
        let mut expected = vec![0x04, 0x7f];
        expected.extend_from_slice(b"name");
        expected.extend_from_slice(&[b'b'; 127]);
        assert_eq!(name_value.encode(), expected);
    }
}
