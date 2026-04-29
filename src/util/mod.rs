use rand::Rng;
use zeroize::Zeroize;

const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub fn random_alnum(len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| ALNUM[rng.gen_range(0..ALNUM.len())] as char)
        .collect()
}

pub fn zeroize_vec(v: &mut Vec<u8>) {
    v.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_random_alnum_length() {
        let s = random_alnum(10);
        assert_eq!(s.len(), 10);
    }

    #[test]
    fn test_random_alnum_chars() {
        let s = random_alnum(100);
        assert!(s.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn test_random_alnum_not_deterministic() {
        let a = random_alnum(16);
        let b = random_alnum(16);
        // Not guaranteed to differ, but astronomically unlikely to be equal
        assert_ne!(a, b);
    }
}
