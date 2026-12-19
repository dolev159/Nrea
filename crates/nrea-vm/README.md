# nrea-vm

Custom bytecode virtualizer and runtime interpreter used by `nrea protect --vm` and `nrea vm`.

Protected modules ship as encrypted, signed payloads. The interpreter decrypts, checks the Ed25519
signature and self-checksum, then executes randomized opcodes. This raises the cost of static
inspection; it does not make client-side logic impossible to analyse.
