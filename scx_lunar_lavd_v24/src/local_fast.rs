//! Portable eligibility model for the experimental select_cpu local dispatch.

pub const GAMING_MODE: u32 = 0;
pub const P_MASK: u64 = 0x0f;
pub const COOLDOWN_NS: u64 = 2_000_000;

pub fn fast_insert_allowed(
    opted_in: bool,
    p_cpu_eligible: bool,
    custom_backlog: bool,
    now_ns: u64,
    last_insert_ns: Option<u64>,
) -> bool {
    opted_in
        && p_cpu_eligible
        && !custom_backlog
        && last_insert_ns.is_none_or(|last| now_ns < last || now_ns - last >= COOLDOWN_NS)
}

pub fn candidate_cpus(online: u64, scheduler_allowed: u64, task_allowed: u64) -> u64 {
    online & scheduler_allowed & task_allowed & P_MASK
}

pub fn eligible(
    enabled: bool,
    exact_profile: bool,
    mode: u32,
    verified_game_membership: bool,
    online: u64,
    scheduler_allowed: u64,
    task_allowed: u64,
) -> bool {
    enabled
        && exact_profile
        && mode == GAMING_MODE
        && verified_game_membership
        && candidate_cpus(online, scheduler_allowed, task_allowed) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_opt_in_exact_profile_gaming_and_verified_game_membership() {
        let masks = (0xff, 0xff, 0x0f);
        assert!(!eligible(
            false,
            true,
            GAMING_MODE,
            false,
            masks.0,
            masks.1,
            masks.2
        ));
        assert!(!eligible(
            true,
            false,
            GAMING_MODE,
            false,
            masks.0,
            masks.1,
            masks.2
        ));
        assert!(!eligible(true, true, 1, true, masks.0, masks.1, masks.2));
        assert!(!eligible(
            true,
            true,
            GAMING_MODE,
            false,
            masks.0,
            masks.1,
            masks.2
        ));
        assert!(eligible(
            true,
            true,
            GAMING_MODE,
            true,
            masks.0,
            masks.1,
            masks.2
        ));
    }

    #[test]
    fn untagged_game_uses_only_previous_p_cpu_while_critical_may_try_other_p() {
        fn candidates(prev: u32, mask: u64, critical: bool) -> Vec<u32> {
            let mut cpus = Vec::new();
            if prev < 4 && mask & (1 << prev) != 0 {
                cpus.push(prev);
            }
            if critical {
                for cpu in 0..4 {
                    if mask & (1 << cpu) != 0 && !cpus.contains(&cpu) {
                        cpus.push(cpu);
                    }
                }
            }
            cpus
        }
        assert_eq!(candidates(2, 0x0f, false), vec![2]);
        assert_eq!(candidates(6, 0x0f, false), Vec::<u32>::new());
        assert_eq!(candidates(2, 0x05, true), vec![2, 0]);
        assert_eq!(candidates(5, 0xf0, true), Vec::<u32>::new());
    }

    #[test]
    fn requires_an_online_scheduler_allowed_p_cpu_in_task_affinity() {
        assert!(eligible(true, true, GAMING_MODE, true, 0xff, 0xff, 0x05)); // P-only
        assert!(!eligible(true, true, GAMING_MODE, true, 0xff, 0xff, 0x80)); // E-only
        assert!(!eligible(true, true, GAMING_MODE, true, 0xff, 0xf0, 0xff)); // no allowed P
        assert!(!eligible(true, true, GAMING_MODE, true, 0xf0, 0xff, 0xff)); // P offline
        assert!(eligible(true, true, GAMING_MODE, true, 0xff, 0xff, 0x81)); // mixed affinity
    }

    #[test]
    fn direct_fast_candidates_never_escape_any_of_the_three_masks_or_p_cluster() {
        for mask in 0u64..=0xff {
            for (online, allowed, task) in
                [(mask, 0xff, 0xff), (0xff, mask, 0xff), (0xff, 0xff, mask)]
            {
                let candidates = candidate_cpus(online, allowed, task);
                assert_eq!(candidates & !(online & allowed & task & P_MASK), 0);
                assert_eq!(candidates & !P_MASK, 0);
            }
        }
    }

    #[test]
    fn fast_insert_is_opt_in_p_only_backpressured_and_cooldown_limited() {
        assert!(!fast_insert_allowed(false, true, false, 10_000_000, None));
        assert!(fast_insert_allowed(true, true, false, 10_000_000, None));
        assert!(!fast_insert_allowed(true, false, false, 10_000_000, None));
        assert!(!fast_insert_allowed(true, true, true, 10_000_000, None));
        assert!(!fast_insert_allowed(
            true,
            true,
            false,
            11_999_999,
            Some(10_000_000)
        ));
        assert!(fast_insert_allowed(
            true,
            true,
            false,
            12_000_000,
            Some(10_000_000)
        ));
    }
}
