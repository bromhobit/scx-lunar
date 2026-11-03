//! Conservative publication order around per-TID reconciliation.
use std::io;

pub fn flags(reserved: u32, active: bool, bit: u32) -> u32 {
    if active {
        reserved | bit
    } else {
        reserved & !bit
    }
}

pub struct GameActivity {
    published: bool,
}

impl GameActivity {
    pub fn new(initial: bool) -> Self {
        Self { published: initial }
    }

    pub fn reconcile(
        &mut self,
        snapshot: io::Result<bool>,
        mut publish: impl FnMut(bool) -> io::Result<()>,
        reconcile_tags: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let active = snapshot?;
        if active && !self.published {
            publish(true)?;
            self.published = true;
        }
        reconcile_tags()?;
        if !active && self.published {
            publish(false)?;
            self.published = false;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    fn fail() -> io::Error {
        io::Error::other("injected failure")
    }

    #[test]
    fn transition_order_and_cached_scans() {
        let mut state = GameActivity::new(false);
        let events = RefCell::new(Vec::new());
        for active in [true, true, false, false] {
            state
                .reconcile(
                    Ok(active),
                    |v| {
                        events.borrow_mut().push(if v { "on" } else { "off" });
                        Ok(())
                    },
                    || {
                        events.borrow_mut().push("tags");
                        Ok(())
                    },
                )
                .unwrap();
        }
        assert_eq!(
            *events.borrow(),
            ["on", "tags", "tags", "tags", "off", "tags"]
        );
    }

    #[test]
    fn errors_preserve_conservative_publication_and_retry() {
        let mut state = GameActivity::new(true);
        assert!(state
            .reconcile(
                Err(fail()),
                |_| panic!("scan failed"),
                || panic!("scan failed")
            )
            .is_err());
        assert!(state.published);
        assert!(state
            .reconcile(Ok(false), |_| panic!("tags failed"), || Err(fail()))
            .is_err());
        assert!(state.published);
        assert!(state
            .reconcile(Ok(false), |_| Err(fail()), || Ok(()))
            .is_err());
        assert!(state.published);
        state.reconcile(Ok(false), |_| Ok(()), || Ok(())).unwrap();
        assert!(!state.published);
        assert!(state
            .reconcile(Ok(true), |_| Err(fail()), || panic!("publish failed"))
            .is_err());
        assert!(!state.published);
        assert!(state
            .reconcile(Ok(true), |_| Ok(()), || Err(fail()))
            .is_err());
        assert!(state.published);
        state
            .reconcile(Ok(true), |_| panic!("already published"), || Ok(()))
            .unwrap();
    }

    #[test]
    fn flags_preserve_local_fast_and_unknown_bits() {
        assert_eq!(flags(0x81, true, 2), 0x83);
        assert_eq!(flags(0x83, false, 2), 0x81);
    }
}
