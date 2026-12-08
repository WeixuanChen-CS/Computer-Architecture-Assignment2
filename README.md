# Experiments with Meltdown and Spectre Attacks

Computer Architecture experiment report | Name: Weixuan Chen | 8 December 2026

> **Note on scope.** This report is analysis-only, not a hands-on reproduction. My only machine is an Apple Silicon (ARM64)
> laptop. Both proof-of-concept repositories assigned — [IAIK/meltdown](https://github.com/IAIK/meltdown) and
> [flxwu/spectre-attack-demo](https://github.com/flxwu/spectre-attack-demo) — contain x86 assembly (`rdtscp`,
> `clflush`, specific cache-timing constants tuned to x86 cache geometry) and target the x86 speculative-execution
> and cache microarchitecture. They do not build or run meaningfully on ARM64, and emulating x86 in software (e.g. QEMU
> user-mode or Rosetta) does not reproduce the attack: both exploits depend on measuring real cache-timing side effects of
> real speculative execution on the host CPU, which an emulator does not reproduce faithfully enough for the timing
> channel to work. I do not have access to an x86 machine (Intel or AMD) to install the required old-kernel Linux VM. I
> raised this with the instructor, who approved submitting an analysis-based report in place of the hands-on
> reproduction. Sections 3 and 4 below describe what setup would have been required and what, concretely, stopped me,
> rather than fabricated screenshots.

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

Meltdown exploits *out-of-order execution* specifically. On the vulnerable CPUs (Intel, pre-mitigation; some
early ARM and some older AMD designs are unaffected because they check permissions before dispatching the load), the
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

The attacker first trains the CPU's branch predictor by repeatedly calling this code with an in-bounds `x`,
so the predictor learns "this branch is usually taken." It then calls it once with an out-of-bounds `x`
chosen so that `array1[x]` lands on a secret byte elsewhere in the victim's memory. Because the branch
predictor still predicts "taken" (it hasn't seen the bounds check fail yet, and the actual comparison result and the
mis-training takes longer to resolve than the predictor's guess), the CPU speculatively executes the body anyway,
reads the secret byte, and uses it to index `array2`, pulling one specific page of `array2` into
cache — exactly as in Meltdown's last step. When the real comparison resolves (mispredicted), the CPU rolls back
architectural state, but the cache line stays warm. A flush+reload scan over `array2`'s 256 candidate pages
then reveals the secret byte. Variant 2 (branch target injection) instead poisons the CPU's indirect-branch predictor
so a victim's indirect call or jump speculatively executes attacker-chosen "gadget" code (even across security
boundaries, e.g. from a guest VM predicting into the hypervisor, or across processes sharing branch-predictor state),
leaking data the same cache-timing way.

### 1.3 Meltdown vs. Spectre, in one line

Meltdown lets unprivileged code read memory it has no architectural right to via a CPU out-of-order bug and is
fixed cheaply in software (kernel page-table isolation); Spectre abuses the branch predictor to make *correct,
privilege-respecting* victim code speculatively leak its own secrets, which is much harder to fix in general because
the vulnerable code pattern (a bounds check before an array access) is everywhere, and the fix generally needs
per-pattern compiler mitigations or hardware changes rather than one kernel patch.

## 2. Demonstration repositories (as assigned)

| Repository | What it demonstrates | x86-specific elements that block an ARM64 run |
|---|---|---|
| [IAIK/meltdown](https://github.com/IAIK/meltdown) (the original PoC authors' code) | End-to-end Meltdown: `kaslr_offset` (find the physical-map offset), `reliability` (flush+reload success rate), `physical_reader` (read one physical address via the bug), `libkdump` and `memdump` (dump a range). | Inline x86 assembly for `rdtscp`/`mfence` timing and `clflush`; relies on the x86 TSX instruction set (`xbegin`/`xend`) or `signal`+`sigsetjmp` to suppress the SIGSEGV from the illegal load, which in turn relies on the x86 permission-check-after-dispatch bug that does not exist on Apple Silicon's CPU design; cache-set/way constants tuned to Intel's cache geometry. |
| [flxwu/spectre-attack-demo](https://github.com/flxwu/spectre-attack-demo) | Variant-1 Spectre: branch-predictor training loop plus flush+reload read-out of a string baked into the victim function's stack. | Same `rdtscp`/`clflush` timing primitives (no ARM64 equivalent instructions used in the code); the branch-misprediction speculation window it relies on is specific to the x86 CPU's predictor and pipeline depth, so the hand-tuned cache-hit/miss threshold would need to be re-derived for a different microarchitecture even if the assembly were ported. |

## 3. Experiment setup attempted, and what stopped it

**What I tried.** I confirmed my only machine is an Apple M3 (ARM64) MacBook. I checked for a virtualization
route: Docker Desktop is installed, which on Apple Silicon runs Linux guests, but only as ARM64 containers/VMs (it uses
Apple's own Hypervisor.framework and ships an ARM64 Linux kernel); it has no option to boot an x86_64 kernel. A
software x86 emulator (e.g. QEMU's `x86_64` system emulation with TCG, not KVM) can run an x86_64 Linux
kernel and could plausibly compile and launch the PoC binaries, but this does not solve the actual problem: Meltdown
and Spectre read out *real* cache-timing side effects of *real* speculative execution in the host CPU's
pipeline. QEMU's TCG translates and interprets guest instructions; it does not speculatively execute a bogus load the
way a real x86 core does, nor does it reproduce x86 cache-line timing, so flush+reload inside such a VM would measure
the emulator's own interpreter overhead, not a cache hit/miss — the proof-of-concept would compile and "run" without
error but would not leak any secret, which would misleadingly look like "it ran and produced no useful result" rather
than clearly failing.

**Problem encountered.** No x86 (Intel or AMD) hardware available to me, and the two required old-kernel Ubuntu
images (both PoCs need a kernel from before the respective patches, i.e. pre-4.15 for Meltdown's KPTI fix and a CPU
microcode predating the Spectre mitigations) need to run on real x86 hardware or an x86 hypervisor with virtualization
assist (VT-x/AMD-V), neither of which Apple Silicon provides for x86 guests.

**How I tried to fix it.** I checked for a spare Intel/AMD machine (none available), asked whether a cloud
x86 VM would be an acceptable substitute given the assignment's "use a Linux virtual machine" wording, and contacted
the instructor directly about the hardware constraint. The instructor approved submitting this analysis-only report
instead of a hands-on run.

**Does it work at the end?** No experiment was run, by agreement with the instructor; see the note above and the
honest statement of limitation here rather than a fabricated result.

## 4. Results

None collected. Had the environment been available, the expected observable results, based on the repositories'
own documentation and published write-ups of this PoC, would have been: for Meltdown, a reliability percentage from
the `reliability` binary (reported by the authors as close to 100% flush+reload accuracy per byte on a
vulnerable, unpatched Intel CPU with a known physical-map offset) and a successfully recovered secret string from
`physical_reader`/`memdump`; for Spectre, the demo's own hard-coded secret strings ("This is
secret data." or similar in the `flxwu` fork) printed back out by the attacker-side read, byte by byte,
despite never being read through a legitimate, in-bounds array access.

## 5. Discussion: how these attacks are fixed

### 5.1 Meltdown fixes

- **Software (used immediately, 2018, cheap but has a performance cost):** *Kernel Page-Table Isolation (KPTI)*.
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
