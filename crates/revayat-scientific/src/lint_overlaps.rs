use std::collections::BTreeMap;

pub(super) fn accept<T: Ord + Copy>(consumed: &mut BTreeMap<T, T>, start: T, end: T) -> bool {
    if consumed
        .range(..end)
        .next_back()
        .is_some_and(|(_, &last_end)| start < last_end)
    {
        return false;
    }
    if start < end {
        consumed.insert(start, end);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, cmp::Ordering};

    thread_local! {
        static COMPARISONS: Cell<usize> = const { Cell::new(0) };
    }

    #[derive(Clone, Copy)]
    struct Measured(usize);
    impl PartialEq for Measured {
        fn eq(&self, other: &Self) -> bool {
            self.0 == other.0
        }
    }
    impl Eq for Measured {}
    impl PartialOrd for Measured {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for Measured {
        fn cmp(&self, other: &Self) -> Ordering {
            COMPARISONS.with(|reads| reads.set(reads.get() + 1));
            self.0.cmp(&other.0)
        }
    }

    #[test]
    fn longest_term_lookup_bounds_overlap_checks_unit() {
        for size in [128, 256, 1024] {
            COMPARISONS.with(|reads| reads.set(0));
            let mut intervals = BTreeMap::new();
            for i in 0..size {
                assert!(accept(&mut intervals, Measured(i * 2), Measured(i * 2 + 2)));
            }
            for i in 0..size {
                assert!(!accept(
                    &mut intervals,
                    Measured(i * 2),
                    Measured(i * 2 + 1)
                ));
            }
            let reads = COMPARISONS.with(Cell::get);
            assert!(reads < size * 100, "size={size}, comparisons={reads}");
        }
    }
}
