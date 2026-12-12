# 2026-12-12 — Public GhostLock and Qualcomm EDL service compatibility triage

**Target:** HONOR 70 FNE-NX9, EEA C431, MagicOS 8.0.0.290C431E4R3P1, Android 14, kernel 5.4.295-qgki-ga2d8945339ca.

**Question:** Do newly visible public tools or the tested FNE-AN00 GhostLock project establish a viable route to a persistent bootloader unlock on this exact C431 handset?

**Result:** No. They establish useful adjacent capabilities, but neither provides target-matched evidence of a persistent unlock.

## 1. GhostLock-HonorFne: real temporary-root research, different exact target

The public [MSEDGE-CORE/GhostLock-HonorFne repository](https://github.com/MSEDGE-CORE/GhostLock-HonorFne) describes itself as an HONOR 70 **FNE-AN00** temporary-root project using GhostLock and a custom KernelSU late-load chain. Its README lists the supported FNE/LSA/TNA kernel builds as:

- 5.4.289-qgki-gf6cb1f712a6e
- 5.4.295-qgki-g0fb2656b2b50

The public [supported-device tracker](https://awesome-temporary-root.pages.dev/devices/) likewise lists HONOR 70 / 60 / 60 Pro as FNE-AN00 / LSA / TNA, with MagicOS 8.0.221 / 8.0.224 and those kernel identifiers. The tracker explicitly warns readers to match the **full** kernel release, not just the Linux version.

The target in this repository is FNE-NX9 EEA C431 with 5.4.295-qgki-ga2d8945339ca. That exact release is not among the listed hardware-tested variants. The fact that the base version is also 5.4.295 is not compatibility proof.

**Scope distinction:** the external project advertises temporary root (per-boot), not a permanent bootloader unlock. Even a separately reproduced EL1 root on this target would not, by itself, prove that the TrustZone / Keymaster protected lock state can be changed. Our exact C431 audit already separates the kernel candidate from the protected KM41 0x202/0x203 state path and from persistent UNLOCKED verification.

The external repository's latest inspected main commit was 2026-11-21; the public device tracker was crawled on 2026-12-12. No FNE-NX9 C431 kernel build was listed in either source.

## 2. A new FNE-NX9 service log is Auth Flash, not an unlock result

A public GSMForum resource posted in December describes UnlockTool 2026.12.09.0 on an HONOR 70 FNE-NX9 identified as **8.0.0.292(C185E7R2P1)**. The visible log says the operation was **Auth Flash**, authenticated, connected to a Qualcomm Firehose programmer, and read the partition map / software information.

Source: [GSMForum — DUMP Unlocktool Honor 70 FNE-NX9 8.0.0.292 (C185E7R2P1)](https://gsmforum.ru/resources/honor-70-fne-nx9.31743/).

What the visible log does not show:

- no bootloader-unlock operation or persistent lock-state transition;
- no Keymaster 0x203 result;
- no RPMB authenticated write;
- no post-reboot UNLOCKED verification;
- no test on this handset's C431 8.0.0.290 build.

Therefore, this is evidence that a third-party service log claims an authenticated EDL/Firehose session for a different FNE-NX9 regional build. It is **not** evidence that the service can unlock C431, or even that the displayed session changed any partition.

This finding is consistent with our original signed Firehose audit: ordinary UFS / GPT operations are not equivalent to authenticated Keymaster device-state writes. Do not purchase or run a service based on the label “Auth Flash” as though it meant “bootloader unlock.”

## 3. Android's generic unlock contract versus the target ABL

The [Android bootloader locking/unlocking documentation](https://source.android.com/docs/core/architecture/bootloader/locking_unlocking) describes the generic contract: the bootloader should reject the unlock command while get_unlock_ability is 0; enabling OEM unlocking in Developer Options should set the ability to 1; and the subsequent user-confirmed unlock operation is destructive and establishes a persistent unlock mode after reset.

This is a generic platform contract, not proof that a vendor implements every command or state transition in that way. On the exact target, our ABL analysis found:

- the standard flashing-unlock handler reads the allow field populated from the FRP final-byte bit;
- the Fastboot command-availability / dispatch policy is a separate gate;
- the subsequent persistent state transition uses the QCOM VerifiedBoot / VBRwDevice route;
- KM41 0x203 is the protected device-state write operation, while 0x208 is a runtime boot-state report.

The previous live observation that an unlock-ability query was rejected before its handler ran must therefore be kept separate from the FRP permission bit and from the protected state-write result.

## 4. Evidence classification

| Candidate | What is actually evidenced | Relevance to C431 permanent unlock |
|---|---|---|
| FNE-AN00 GhostLock project | Public project documents temporary root on different FNE/LSA/TNA kernel releases. | Not a validated C431 port and not a bootloader-unlock method. |
| Public FNE-NX9 C185 Auth Flash log | Third-party log shows authenticated Firehose connection and partition-map / software-info readout on 8.0.0.292 C185. | Different region/build; no lock-state write or unlock outcome shown. |
| Android Developer Options | AOSP documents a generic OEM-unlock permission contract; our next target-specific check is the actual MagicOS row and state. | Can clarify the Android-side permission gate, not prove secure-state transition. |
| Original C431 ABL / KM41 analysis | Static original-firmware mapping of the FRP allow gate, Fastboot command path and protected Keymaster state-write boundary. | Strongest target-specific evidence, but still no successful persistent UNLOCKED transition. |

## 5. Next research sequence

1. Capture the Developer Options OEM unlocking row without interacting with it.
2. Run [the new read-only OEM signal collector](../tools/collect_fne_oem_unlock_signals_readonly.py) and compare the reported properties with the screen.
3. If permission appears enabled, investigate the exact locked-mode command gate and the distinction between command dispatch, ABL local state and the protected 0x202/0x203 backend. Do not infer success from a generic Android property.
4. Treat any new service/tool claim as relevant only after it identifies the exact C431 build, operation performed, protected-state result and post-reboot lock state.
5. Keep GhostLock root as a separate research branch; it is not the goal and must not be conflated with unlocking.

**Conclusion as of 2026-12-12:** no new public source found in this triage demonstrates a persistent bootloader unlock for FNE-NX9 C431 8.0.0.290. The FNE-AN00 root project and the C185 Auth Flash log are adjacent evidence only, not a transferable unlock method.
