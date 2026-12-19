# nrea-vm

Custom bytecode virtualizer and runtime integrity guards used by `nrea protect --vm` and `nrea vm`.

This crate compiles a small DSL (license checks, game rules, auth routines) into a per-build randomized instruction set, encrypts the payload with AES-256-GCM, and executes it in a flattened interpreter. Runtime guards verify an Ed25519 module signature and a self-checksum, and fail closed on tampering.

Client-side virtualization raises reverse-engineering cost. It does not make analysis impossible, and secrets or authority still belong on a server.
