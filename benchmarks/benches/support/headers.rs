// Queries, successful answers, referral, NXDOMAIN, truncation, SERVFAIL,
// and a DNSSEC-aware response. Only the 12-byte header is measured.
pub const HEADERS: [[u8; 12]; 8] = [
    [1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
    [3, 4, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0],
    [5, 6, 0x84, 0, 0, 1, 0, 2, 0, 0, 0, 1],
    [7, 8, 0x80, 0, 0, 1, 0, 0, 0, 4, 0, 8],
    [9, 10, 0x81, 0x83, 0, 1, 0, 0, 0, 1, 0, 0],
    [11, 12, 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0],
    [13, 14, 0x81, 0x82, 0, 1, 0, 0, 0, 0, 0, 0],
    [15, 16, 0x81, 0xb0, 0, 1, 0, 3, 0, 2, 0, 1],
];
