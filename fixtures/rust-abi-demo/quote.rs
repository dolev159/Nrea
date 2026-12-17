#![no_std]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[cfg_attr(wide, no_mangle)]
pub extern "C" fn seat_rate_cents(tier: u32) -> u32 {
    match tier {
        0 => 2900,
        1 => 5400,
        _ => 0,
    }
}

#[cfg_attr(wide, no_mangle)]
pub extern "C" fn seat_ceiling(tier: u32) -> u32 {
    match tier {
        0 => 25,
        1 => 100,
        _ => 0,
    }
}

#[no_mangle]
pub extern "C" fn quote_cents(tier: u32, seats: u32) -> i32 {
    if seats == 0 || seats > seat_ceiling(tier) {
        return -1;
    }
    let subtotal = seats * seat_rate_cents(tier);
    let percent = match seats {
        1..=9 => 100,
        10..=49 => 95,
        _ => 90,
    };
    (subtotal * percent / 100) as i32
}
