//! Tideclock: a deterministic tide-and-skiff game loop with a CLI self-test.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct World {
    tick: u32,
    tide: i32,
    cargo: i32,
    docked: bool,
}

impl World {
    fn new() -> Self {
        Self {
            tick: 0,
            tide: 0,
            cargo: 0,
            docked: true,
        }
    }

    fn step(&mut self, thrust: i32) {
        self.tick += 1;
        self.tide = ((self.tick as i32 * 3) % 11) - 5;
        if self.docked {
            if thrust > 0 && self.tide >= 0 {
                self.docked = false;
            }
            return;
        }
        self.cargo += thrust.max(0);
        if thrust < 0 && self.tide <= 0 {
            self.docked = true;
        }
    }

    fn score(&self) -> i32 {
        self.cargo * 10 + if self.docked { 5 } else { 0 } + self.tick as i32
    }
}

fn simulate() -> World {
    let mut world = World::new();
    let thrusts = [1, 1, 2, 0, 2, -1, 1, -1, 0, -1];
    for thrust in thrusts {
        world.step(thrust);
    }
    world
}

fn main() {
    let world = simulate();
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--self-test") {
        if world.score() != 65 || world.tick != 10 {
            eprintln!("TIDECLOCK_FAIL score={} tick={}", world.score(), world.tick);
            std::process::exit(1);
        }
        println!("TIDECLOCK_PASS score={}", world.score());
        return;
    }
    println!(
        "tideclock tick={} tide={} cargo={} docked={} score={}",
        world.tick,
        world.tide,
        world.cargo,
        world.docked,
        world.score()
    );
}
