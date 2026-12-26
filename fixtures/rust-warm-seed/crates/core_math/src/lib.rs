pub fn compute(a: u64, b: u64) -> u64 {
    a.wrapping_mul(31).wrapping_add(b)
}
