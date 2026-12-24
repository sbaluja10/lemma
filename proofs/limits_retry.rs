//! RET-01..04. Check the production table with a selected key and one
//! unrelated entry. Longer tables and resolver ownership require separate review.
include!("../src/lib.rs");
#[path = "../src/limits/types.rs"]
mod types;
use types::{Denied, Protocol};

mod retry {
    include!("../src/limits/retry.rs");

    fn udp(name: &Name) -> RetryKey<'_> {
        RetryKey {
            name,
            qtype: 1,
            ip: IpAddr::from([192, 0, 2, 1]),
            protocol: Protocol::Udp,
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn retry_initialisation() {
        let retries: u8 = kani::any();
        match RetryTable::new(retries) {
            Ok(table) => {
                assert!(retries <= 2);
                assert_eq!(table.limit, 1 + retries);
                assert!(table.entries.is_empty());
            }
            Err(error) => {
                assert!(retries > 2);
                assert!(matches!(error, Denied::Invalid));
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn retry_identity() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let left = Name::from_labels([[a].as_slice()]).unwrap();
        let right = Name::from_labels([[b].as_slice()]).unwrap();
        let key = RetryKey {
            name: &right,
            qtype: kani::any(),
            ip: IpAddr::from(kani::any::<[u8; 4]>()),
            protocol: if kani::any() {
                Protocol::Udp
            } else {
                Protocol::Tcp
            },
        };
        let same = a.eq_ignore_ascii_case(&b)
            && key.qtype == 1
            && key.ip == udp(&left).ip
            && key.protocol == Protocol::Udp;
        let mut table = RetryTable::new(0).unwrap();
        table.record(udp(&left)).unwrap();
        let result = table.record(key);
        if same {
            assert!(matches!(result, Err(Denied::Retries)));
            assert_eq!(table.entries.len(), 1);
        } else {
            assert!(result.is_ok());
            assert_eq!(table.entries.len(), 2);
            assert_eq!(table.entries[1].key(), key);
            assert_eq!(table.entries[1].attempts, 1);
        }
        assert_eq!(table.entries[0].key(), udp(&left));
        assert_eq!(table.entries[0].attempts, 1);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn retry_transition_and_resumption() {
        let retries: u8 = kani::any();
        kani::assume(retries <= 2);
        let mut table = RetryTable::new(retries).unwrap();
        let parent = udp(&Name::ROOT);
        let fallback = RetryKey {
            protocol: Protocol::Tcp,
            ..parent
        };
        let before: u8 = kani::any();
        kani::assume(before > 0 && before <= 1 + retries);
        let other: u8 = kani::any();
        kani::assume(other > 0 && other <= 1 + retries);
        // Start directly in a valid two-key state. Insertion is checked by retry_identity.
        let entry = |protocol, attempts| Entry {
            name: Name::ROOT,
            qtype: 1,
            ip: parent.ip,
            protocol,
            attempts,
        };
        table.entries = vec![entry(Protocol::Udp, before), entry(Protocol::Tcp, other)];
        let selected = usize::from(kani::any::<bool>());
        let (parent, fallback, before, other) = if selected == 0 {
            (parent, fallback, before, other)
        } else {
            (fallback, parent, other, before)
        };
        let result = table.record(parent);
        if before == 1 + retries {
            assert!(matches!(result, Err(Denied::Retries)));
            assert_eq!(table.entries[selected].attempts, before);
        } else {
            assert!(result.is_ok());
            assert_eq!(table.entries[selected].attempts, before + 1);
        }
        assert_eq!(table.limit, 1 + retries);
        assert_eq!(table.entries.len(), 2);
        assert_eq!(table.entries[selected].key(), parent);
        assert_eq!(table.entries[1 - selected].key(), fallback);
        assert_eq!(table.entries[1 - selected].attempts, other);
    }
}
