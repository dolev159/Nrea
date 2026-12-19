//! OS CSPRNG helper. No `unwrap` on the entropy path.

pub fn rand_bytes(buf: &mut [u8]) -> Result<(), String> {
    getrandom::getrandom(buf).map_err(|e| format!("CSPRNG unavailable: {e}"))
}

pub fn rand_array<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    rand_bytes(&mut buf)?;
    Ok(buf)
}
