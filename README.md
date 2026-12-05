# WolvCTF 2026 Pwn

| Challenge | Flag |
|---|---|
| 01 Blue Market | `wctf{bluem4rket_4qtb786aidwh1etd}` |
| 02 Blue Bus | `wctf{bus_ni9davhafgyy8iqq}` |
| 03 Comment Card | `wctf{c0mm3nt_hqwx3i5r9jhjik7d}` |
| 04 Deferred Receipt | `wctf{deferred_receipt_2b6f4058047e5aeb8e1a75aa}` |
| 05 Gate 7 | `wctf{p0p_rd1_ret_th3_gate_1s_0p3n}` |
| 06 Linker Lite | `wctf{n0_le4k_n0_pr0blem_ret2dlresolve}` |
| 07 No Open Door | `wctf{y0u_f0rg0t_t0_cl0se_0penat2}` |

Each folder includes the challenge binary next to its `solver.py`. Challenge READMEs hold the full writeup.

## Tools

| Tool | Use |
|---|---|
| `checksec` | binary protections |
| `file`, `strings`, `nm`, `readelf`, `objdump` | recon and disassembly |
| `radare2`, Ghidra | stripped/static binary analysis |
| `gdb` + GEF | debugging, crash and syscall inspection |
| `python3` + pwntools | exploit scripts, ROP, ret2dlresolve |
| `ROPgadget` / pwntools `ROP` | gadget search |
| `qemu-system-x86_64` | booting disk image |

Run: `pip install pwntools` then `python3 <folder>/solver.py`.
