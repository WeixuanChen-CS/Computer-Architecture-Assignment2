# Experiments with Meltdown and Spectre Attacks

Computer Architecture experiment report | Name: Weixuan Chen | 8 December 2026

> **Note on scope.** This report is analysis-only for Meltdown, and includes a real, reproduced run for Spectre. The
> available local machine is an Apple Silicon (ARM64) laptop. Both proof-of-concept repositories assigned —
> [IAIK/meltdown](https://github.com/IAIK/meltdown) and [flxwu/spectre-attack-demo](https://github.com/flxwu/spectre-attack-demo)
> — contain x86 assembly (`rdtscp`, `clflush`, cache-timing constants tuned to x86 cache geometry) and depend on measuring
> real cache-timing side effects of real speculative execution on the host CPU; neither builds into a meaningful result on
> ARM64, and emulating x86 in software (QEMU TCG, Rosetta) does not reproduce the timing side channel either. The two
> exploits are not equally blocked, however: Meltdown needs a genuinely vulnerable x86 CPU running an old, pre-KPTI kernel;
> no such environment was found for this submission (older-generation cloud instances may still be vulnerable depending
> on the underlying hardware and virtualization layer, which was not something this search could confirm either way),
> so that part remains analysis-only. Spectre variant 1, as implemented
> in the assigned demo, is a plain user-space program with no special kernel requirement — the demo's own README reports
> it working on a rented AWS EC2 Xeon instance running a stock Ubuntu Server kernel — so a rented x86 cloud instance (a
> Google Cloud Compute Engine `e2-small` VM, Ubuntu 22.04, Intel Xeon) was provisioned and used to actually run it.
> Sections 3 and 4 give the setup and the real captured output for Spectre, and the concrete hardware blocker for
> Meltdown, rather than fabricated screenshots.

A rendered [PDF version](report.pdf) of this report is also included in this repository.

## 1. How the attacks work

Both attacks exploit the same underlying feature: modern out-of-order, superscalar CPUs execute instructions
*speculatively*, ahead of knowing whether they should actually run (e.g. before a branch condition or a permission
check has resolved), to keep the pipeline busy. If the speculation turns out to be wrong, the CPU discards the
speculative instructions' architectural results (registers, memory writes) — but it does not undo their
*microarchitectural* side effects, chiefly which cache lines they pulled into the CPU cache. An attacker can turn
that leftover cache state into a readable signal with a cache-timing side channel: access a sequence of distinct
addresses, then time how long it takes to re-access each one. An address that is now cached (fast, `clflush`
+ reload in roughly 100–200 cycles) was the one touched during the mis-speculated execution; the rest are slow (memory
latency, hundreds of cycles). This is the generic **flush+reload** (or evict+reload) technique both repositories use.

### 1.1 Meltdown (CVE-2017-5754, "rogue data cache load")

Meltdown exploits *out-of-order execution* specifically. On the vulnerable CPUs (effectively all mainstream Intel x86
CPUs pre-mitigation, plus some ARM designs sharing the same ordering; AMD's x86 processors are not affected, since they
check permissions before dispatching the load), the
CPU allows a load instruction to read from an address the current (unprivileged) process has no permission to read —
for example, a kernel address mapped into every process's address space for efficiency — before the permission check
that should fault on it has completed. The result of that illegal load is used, still within the speculative/
out-of-order window, as an index to touch one of 256 (or 512, to add noise resistance) probe pages, e.g.
`probe[secret_byte * 4096]`. The CPU then retires the permission check, sees it failed, raises a fault, and
discards the load's architectural result — but the probe page that was touched is already in the cache. The attacker
suppresses the fault from crashing the process (the two repositories do this differently: TSX transactional memory
regions that simply abort instead of signalling the kernel, or a signal handler that catches `SIGSEGV` and longjmps
back), then measures access time to all 256 probe pages with flush+reload: the one fast page's index is the leaked
byte. Repeating this for consecutive addresses with retries (because speculation does not fire every time) reads
out arbitrary kernel or other-process memory at useful speed (the IAIK repo reports roughly KB/s with a sizeable error
rate before error-correction).

### 1.2 Spectre (CVE-2017-5753 "bounds check bypass", CVE-2017-5715 "branch target injection")

Spectre exploits *speculative execution past a branch*, not out-of-order loads specifically, and unlike
Meltdown it does not rely on a CPU permission-check bug — it works even on CPUs where privilege separation is
correctly enforced, because it never actually issues a privileged access; it tricks *victim* code (which does have
legitimate access to the secret) into executing, speculatively, a path it would never take architecturally. The
canonical variant 1 (bounds check bypass, used in the assigned demo) looks like:

```c
if (x < array1_size)
    y = array2[array1[x] * 4096];
```

The attacker first trains the CPU's branch predictor by repeatedly calling this code with an in-bounds `x`, so the
predictor learns "this branch is usually taken" (the assigned demo trains with five in-bounds calls for every
out-of-bounds one, chosen with a branch-free bit-twiddling trick rather than an `if`, so as not to tip off the predictor
itself). Before every training call it also flushes the bounds variable (`array1_size`) from cache with `clflush`, so
the comparison `x < array1_size` is slowed by a cache miss; this widens the speculative window in which the predicted
branch runs before the real comparison resolves. It then calls the code once with an out-of-bounds `x` chosen so that
`array1[x]` lands on a secret byte elsewhere in the process's memory (the assigned demo computes this offset directly
from the address of a global secret string, within the same process — it demonstrates the mechanism rather than a real
privilege boundary). Because the branch predictor still predicts "taken", the CPU speculatively executes the body
anyway, reads the secret byte, and uses it to index `array2`, pulling one specific page of `array2` into cache —
exactly as in Meltdown's last step. When the real comparison resolves (mispredicted), the CPU rolls back architectural
state, but the cache line stays warm. A flush+reload scan over `array2`'s 256 candidate pages then reveals the secret
byte. Variant 2 (branch target injection) instead poisons the CPU's indirect-branch predictor so a victim's indirect
call or jump speculatively executes attacker-chosen "gadget" code (even across security boundaries, e.g. from a guest
VM predicting into the hypervisor, or across processes sharing branch-predictor state), leaking data the same
cache-timing way.

### 1.3 Meltdown vs. Spectre, in one line

Meltdown lets unprivileged code read memory it has no architectural right to via a CPU out-of-order bug and is
fixed relatively cheaply in software (kernel page-table isolation); Spectre abuses the branch predictor to make *correct,
privilege-respecting* victim code speculatively leak its own secrets, which is much harder to fix in general because
the vulnerable code pattern (a bounds check before an array access) is everywhere, and the fix generally needs
per-pattern compiler mitigations or hardware changes rather than one kernel patch.

## 2. Demonstration repositories (as assigned)

| Repository | What it demonstrates | x86-specific elements that block an ARM64 run |
|---|---|---|
| [IAIK/meltdown](https://github.com/IAIK/meltdown) (the original PoC authors' code) | End-to-end Meltdown: `kaslr_offset` (find the physical-map offset), `reliability` (flush+reload success rate), `physical_reader` (read one physical address via the bug), `libkdump` and `memdump` (dump a range). | Inline x86 assembly for `rdtscp`/`mfence` timing and `clflush`; relies on the x86 TSX instruction set (`xbegin`/`xend`) or `signal`+`sigsetjmp` to suppress the SIGSEGV from the illegal load, which in turn relies on the x86 permission-check-after-dispatch bug that does not exist on Apple Silicon's CPU design; cache-set/way constants tuned to Intel's cache geometry. |
| [flxwu/spectre-attack-demo](https://github.com/flxwu/spectre-attack-demo) | Variant-1 Spectre: branch-predictor training loop (with `clflush` on the bounds variable) plus flush+reload read-out of two global string constants ("This is some sample sensitive data", "This is some other sample sensitive data") stored in the process's own data/rodata section, not the stack. | Same `rdtscp`/`clflush` timing primitives (no ARM64 equivalent instructions used in the code); the branch-misprediction speculation window it relies on is specific to the x86 CPU's predictor and pipeline depth, so the hand-tuned cache-hit/miss threshold would need to be re-derived for a different microarchitecture even if the assembly were ported. Unlike Meltdown's demo, this one needs no special kernel version, and its own README reports it running on a rented x86 cloud instance. |

## 3. Experiment setup attempted, and what stopped it

**Setup considered.** The available machine is an Apple M3 (ARM64) MacBook. Docker Desktop on Apple Silicon runs only
ARM64 Linux guests (Apple's own Hypervisor.framework, no x86_64 kernel option). A software x86 emulator (e.g. QEMU's
`x86_64` system emulation with TCG, not hardware-assisted virtualization) can compile and launch the PoC binaries, but
does not solve the underlying problem for either exploit: both read out real cache-timing side effects of real
speculative execution in the host CPU's pipeline, and TCG interprets guest instructions rather than speculatively
executing them, so flush+reload inside such a VM would measure interpreter overhead, not a genuine cache hit/miss — it
would compile and "run" without error but leak nothing, which would misleadingly look like a working but inconclusive
run rather than a clear failure.

**Meltdown.** IAIK/meltdown needs a CPU on which the out-of-order permission-check bug is actually present
(effectively unpatched, pre-2018-era Intel silicon) and an old, pre-KPTI (pre-4.15) kernel running natively on that
CPU. No such hardware is available locally, and a generic current-generation x86 cloud instance would not reproduce the
bug either, since current cloud CPUs are patched in hardware or run KPTI by default. An older-generation cloud instance
(e.g. an early Haswell/Broadwell-era AWS instance type) running an old kernel might still be vulnerable, but whether
that is actually reachable depends on the hypervisor and the provider's own microcode/firmware patching, which this
report did not verify either way; no usable environment was found for this submission, so this is reported as a
blocker for this attempt rather than a categorical impossibility.

**Spectre.** flxwu/spectre-attack-demo is less restrictive: variant 1 runs as an ordinary user-space process with no
privileged kernel feature and no special kernel version — its own README reports it working on both a personal laptop
and a rented AWS EC2 Xeon E5-2676 v3 instance running stock Ubuntu Server 16.04. A rented x86 cloud instance is
therefore a plausible route to a real result, and this was attempted for this submission: a Google Cloud Compute Engine
VM (`e2-small`, Ubuntu 22.04 LTS, Intel Xeon CPU @ 2.20GHz, `x86_64`) was provisioned, the demo's unmodified
`spectre.c` was compiled with `gcc -O0 -o spectre_built spectre.c`, and the resulting binary was run directly over
SSH. The VM was deleted immediately afterward to stop billing.

**How the limitation was addressed.** No spare Intel/AMD machine was available locally. For Meltdown, the instructor
approved submitting an analysis-only report in place of a hands-on run, since no usable vulnerable pre-KPTI x86
environment was found. For Spectre, a rented x86 cloud VM removed the blocker entirely, so a real run was done instead
of relying on the approval.

**Does it work at the end?** Meltdown: no experiment was run, for the hardware-blocker reason above. Spectre: yes —
the attack was run on real x86 hardware and recovered the secret string byte by byte (Section 4).

## 4. Results

**Meltdown.** None collected — no experiment was run, since no vulnerable pre-KPTI x86 CPU was available (Section 3).
Had the environment been available, the expected result, based on IAIK's own published write-ups, would have been a
reliability percentage from the `reliability` binary (reported by the authors as close to 100% flush+reload accuracy
per byte on vulnerable, unpatched hardware with a known physical-map offset) and a successfully recovered secret
string from `physical_reader`/`memdump`.

**Spectre.** A real result was collected on the rented x86 instance. The unmodified demo recovered the secret string
"This is some sample sensitive data" from the process's own data/rodata section, through the mis-trained branch and a
flush+reload scan, byte by byte, via a malicious out-of-bounds index `x` — exactly the mechanism described in Section
1.2. A representative excerpt of the raw output (one line per leaked byte; `Success` marks a byte the demo's own
confidence threshold accepted outright, `Unclear` a byte it printed at lower confidence, though in every line below the
top-scoring candidate is still the correct byte):

```
Reading 100 bytes:
Reading at malicious_x = 0xffffffffffffdfc8... Unclear: 0x54=’T’ score=997 (second best: 0x02 score=787)
Reading at malicious_x = 0xffffffffffffdfc9... Unclear: 0x68=’h’ score=998 (second best: 0x02 score=845)
Reading at malicious_x = 0xffffffffffffdfca... Unclear: 0x69=’i’ score=999 (second best: 0x02 score=846)
Reading at malicious_x = 0xffffffffffffdfcb... Unclear: 0x73=’s’ score=999 (second best: 0x02 score=849)
Reading at malicious_x = 0xffffffffffffdfcc... Unclear: 0x20=’ ’ score=998 (second best: 0x02 score=841)
...
Reading at malicious_x = 0xffffffffffffdfe0... Success: 0x69=’i’ score=21 (second best: 0x02 score=8)
...
```

(full 100-line log in `spectre_run_full.log`, included in the submission.) Decoding the top-scoring byte at every
offset spells out `This is some sample sensitive data`, then the second secret string, then some adjacent
static/format strings from the binary's own data section — the demo reads a fixed 100-byte run starting at the first
secret's address rather than stopping at its length, so it leaks whatever follows it in memory too, which matches the
source and is expected, not an error.

**Environment evidence.** The original VM was deleted right after the run above, so a second, identically configured
VM (same zone, same `e2-small` machine type, freshly created) was used to capture `uname -a`, `lscpu` and
`gcc --version` output, saved as `spectre_vm_environment.txt` in the submission. It confirms `x86_64`, an
"Intel(R) Xeon(R) CPU @ 2.20GHz" (model 79, i.e. a Broadwell-generation Xeon E5 v4-family part, under KVM
virtualization), and GCC 11.4.0. `lscpu`'s own vulnerability line reads "Spectre v1: Mitigation; usercopy/swapgs
barriers and __user pointer sanitization" — this hardens the user/kernel syscall boundary specifically, and does not
block this demo, since its "victim" code and secret both live in the same unprivileged process rather than crossing
that boundary (consistent with Section 1.2's note that it demonstrates the mechanism rather than a real privilege
boundary). A third, identically configured VM was then used to run the build and the PoC live in a visible terminal
session, so a real screenshot could be taken, showing the SSH command, `uname -a`, the `lscpu` model line, and the live
leaked bytes all in one frame:

![Terminal screenshot: SSH to the x86 cloud VM, uname -a, lscpu model line, and live Spectre PoC byte-leak output](spectre_run_screenshot.png)

Screenshot of the actual terminal session on the rented x86 VM (`spectre_run_screenshot.png`, included in the
submission). This run happened not to cross the demo's own "Success" confidence threshold on any byte in the lines
shown, but the top-scoring byte at every offset still matches the known secret, consistent with the reliability data
below.

**Reliability across repeated runs.** The same unmodified binary was run 5 times on that second VM. By the demo's own
confidence threshold, the number of the 100 bytes marked `Success` varied a lot between runs (11, 6, 8, 2, then 4 out
of 100), but checking the actual top-scoring byte at each offset against the known 34-byte secret "This is some sample
sensitive data" (the ground truth, since it is hard-coded in the demo's own source) gives 34/34 correct on every one
of the 5 runs. So the demo's own `Success` marker, which requires a large score margin, is a conservative lower bound
on reliability here; the byte the attack actually settles on is far more often right than that marker alone suggests,
at least for this short, single-string target on this hardware.

## 5. Discussion: how these attacks are fixed

### 5.1 Meltdown fixes

- **Software (used immediately, 2018, relatively cheap to deploy but not free at runtime):** *Kernel Page-Table
  Isolation (KPTI)*.
  The kernel address space is no longer mapped into user-mode page tables at all (previously it was mapped but marked
  privileged, which is exactly what the out-of-order bug bypasses). Switching between user and kernel mode now also
  switches page tables, which costs extra TLB flushes and syscall/interrupt overhead (reported overhead ranged roughly
  5–30% depending on how syscall-heavy the workload is), but it removes the kernel address from the process entirely, so
  there is nothing left for the illegal load to leak.
- **Hardware (since, e.g., later Intel generations and all non-vulnerable designs including Apple Silicon and
  modern AMD at the time):** make the permission check part of the load's critical path instead of letting the
  faulting load's result reach dependent instructions before the check resolves — i.e. do not let a privilege fault be
  "speculatively bypassed." This removes the overhead of KPTI entirely once the CPU itself is not vulnerable.

### 5.2 Spectre fixes

Harder, because the vulnerable pattern (branch, then memory access) is a normal, correct code shape, and the
victim's own code is doing nothing wrong architecturally.

- **Software, compiler-level:** insert a serializing/speculation-barrier instruction (`lfence` on x86,
  analogous barriers elsewhere) after bounds checks that guard sensitive array accesses, so the CPU cannot speculate
  past the check (this is what the `__builtin_speculation_safe_value`/"Spectre mitigation" compiler flags
  insert); "retpoline" sequences replace indirect branches/calls with a construct that cannot be speculatively
  predicted, addressing variant 2 specifically.
- **Software, OS/firmware:** microcode updates add new instructions/MSRs (e.g. IBRS, IBPB, STIBP) that let the OS
  explicitly flush or restrict branch-predictor state across privilege or context switches, closing the cross-process
  and guest-to-hypervisor leakage paths used by variant 2; this is combined with microcode from the CPU vendor and is
  not a pure software fix but requires both.
- **Hardware:** newer microarchitectures add dedicated, per-privilege-level or per-context branch-predictor state
  (so one context's training cannot steer another's prediction) and some add explicit instructions to invalidate
  speculation state at a trust boundary, reducing reliance on compiler-inserted barriers at every sensitive site.
- **General cost trade-off for both:** every fix either adds instructions/barriers (direct performance cost) or
  removes a predictor optimization (indirect cost through more branch mispredictions), which is why Spectre mitigations
  in particular are applied selectively — at trust boundaries and known-sensitive code, not universally — rather than
  everywhere.

## References

1. M. Lipp et al. Meltdown: Reading Kernel Memory from User Space. USENIX Security 2018.
2. P. Kocher et al. Spectre Attacks: Exploiting Speculative Execution. IEEE S&P 2019.
3. [github.com/IAIK/meltdown](https://github.com/IAIK/meltdown)
4. [github.com/flxwu/spectre-attack-demo](https://github.com/flxwu/spectre-attack-demo)
5. [meltdownattack.com](https://meltdownattack.com), [spectreattack.com](https://spectreattack.com)
