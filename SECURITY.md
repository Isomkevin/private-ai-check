# Security policy

## Responsible use
`paicheck` is a self-audit tool. Use it only on machines, networks and services you own or have written permission to test. The `--host` option is for checking your own servers' public addresses, not other people's.

## Reporting a vulnerability in paicheck
Please do not open a public issue. Email kevinisom9000@gmail.com with the details and steps to reproduce. You will get an acknowledgement within 72 hours.

## Scope
`paicheck` never loads or executes model files: pickle files are inspected at the opcode level only. If you find a way to make scanning execute code, that is a critical bug. Please report it.
