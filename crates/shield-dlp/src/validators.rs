//! Checksums and format validators for Korean identifiers and cards.

/// Valid calendar date for the century implied by the RRN gender digit.
pub fn valid_birth_date(gender: u8, yy: u32, mm: u32, dd: u32) -> bool {
    let century = match gender {
        1 | 2 | 5 | 6 => 1900,
        3 | 4 | 7 | 8 => 2000,
        9 | 0 => 1800,
        _ => return false,
    };
    let year = century + yy;
    if !(1..=12).contains(&mm) || dd == 0 {
        return false;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let dim = match mm {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    dd <= dim
}

fn rrn_sum(d: &[u8]) -> u32 {
    const W: [u32; 12] = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
    d.iter().zip(W).map(|(&x, w)| u32::from(x) * w).sum()
}

/// Resident registration number checksum (13 digits).
pub fn rrn_checksum(d: &[u8]) -> bool {
    d.len() == 13 && (11 - rrn_sum(d) % 11) % 10 == u32::from(d[12])
}

/// Foreigner registration number checksum (13 digits).
pub fn frn_checksum(d: &[u8]) -> bool {
    d.len() == 13 && ((11 - rrn_sum(d) % 11) % 10 + 2) % 10 == u32::from(d[12])
}

/// Business registration number checksum (10 digits).
pub fn brn_checksum(d: &[u8]) -> bool {
    if d.len() != 10 {
        return false;
    }
    const W: [u32; 9] = [1, 3, 7, 1, 3, 7, 1, 3, 5];
    let mut sum: u32 = d.iter().zip(W).map(|(&x, w)| u32::from(x) * w).sum();
    sum += u32::from(d[8]) * 5 / 10;
    (10 - sum % 10) % 10 == u32::from(d[9])
}

pub fn luhn(d: &[u8]) -> bool {
    if d.len() < 12 {
        return false;
    }
    let mut sum = 0u32;
    for (i, &x) in d.iter().rev().enumerate() {
        let mut v = u32::from(x);
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

fn prefix(d: &[u8], n: usize) -> u32 {
    d.iter().take(n).fold(0, |a, &x| a * 10 + u32::from(x))
}

/// Issuer identification number / length plausibility.
pub fn card_iin_ok(d: &[u8]) -> bool {
    let n = d.len();
    let p1 = prefix(d, 1);
    let p2 = prefix(d, 2);
    let p3 = prefix(d, 3);
    let p4 = prefix(d, 4);
    match () {
        _ if p1 == 4 => matches!(n, 13 | 16 | 19),
        _ if (51..=55).contains(&p2) || (2221..=2720).contains(&p4) => n == 16,
        _ if p2 == 34 || p2 == 37 => n == 15,
        _ if p4 == 6011 || p2 == 65 || (644..=649).contains(&p3) => matches!(n, 16 | 19),
        _ if (3528..=3589).contains(&p4) => (16..=19).contains(&n),
        _ if (300..=305).contains(&p3) || p2 == 36 || p2 == 38 => (14..=19).contains(&n),
        _ if p2 == 62 => (16..=19).contains(&n),
        // domestic BC / local cards
        _ if p1 == 9 => n == 16,
        _ => false,
    }
}

/// Digits of `s` as numbers.
pub fn digits(s: &str) -> Vec<u8> {
    s.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rrn_known() {
        // 900101-1234568 is a classic valid example
        assert!(rrn_checksum(&digits("9001011234568")));
        assert!(!rrn_checksum(&digits("9001011234567")));
    }

    #[test]
    fn frn_known() {
        let mut d = digits("900101523456");
        // find the checksum digit that satisfies the foreigner rule
        let c = (0..10u8)
            .find(|c| {
                d.push(*c);
                let ok = frn_checksum(&d);
                d.pop();
                ok
            })
            .unwrap();
        d.push(c);
        assert!(frn_checksum(&d));
        assert!(!rrn_checksum(&d) || c == (11 - rrn_sum(&d) % 11) as u8 % 10);
    }

    #[test]
    fn brn_known() {
        assert!(brn_checksum(&digits("1248100998")));
        assert!(!brn_checksum(&digits("1248100999")));
    }

    #[test]
    fn card_known() {
        assert!(luhn(&digits("4111111111111111")));
        assert!(card_iin_ok(&digits("4111111111111111")));
        assert!(!luhn(&digits("4111111111111112")));
        assert!(card_iin_ok(&digits("5500000000000004")));
        assert!(!card_iin_ok(&digits("1234567890123452")));
    }

    #[test]
    fn dates() {
        assert!(valid_birth_date(3, 0, 2, 29));
        assert!(!valid_birth_date(4, 1, 2, 29));
        assert!(!valid_birth_date(1, 90, 13, 1));
    }
}
