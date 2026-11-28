# Bench evidence

These JSON records hold the measurements and observations behind the results in `docs/results.md`. Device addresses and serial-port names are omitted.

- `september-08-boundaries.json`: AES padding at 15/16/17 bytes, the 255/256-byte sender limit, repeated delivery, and restart/power-cycle recovery.
- `september-11-callback.json`: one malformed-response timeout followed by two matched transactions.
- `september-14-six-command.json`: the six-command smoke test with per-command RTT and AES timing.

The September 8 and September 11 records combine manual hardware actions with captured serial output. The September 14 record is derived from simultaneous serial captures of both boards. Loaded firmware was not read back from flash for any run.

Run `python verify_results.py` to recompute the aggregate timing values.
