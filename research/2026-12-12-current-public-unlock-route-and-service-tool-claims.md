# 2026-12-12 — Current public unlock-route and service-tool claim audit

**Target:** HONOR 70 FNE-NX9, EEA C431, MagicOS 8.0.0.290(C431E4R3P1), Android 14, kernel `5.4.295-qgki-ga2d8945339ca`.

**Question:** Does a currently documented official or commercial route establish a persistent bootloader unlock for this exact target?

**Conclusion:** No public source inspected in this pass demonstrates a persistent UNLOCKED transition on FNE-NX9 C431 8.0.0.290. Several nearby service capabilities exist, but the available evidence identifies them as Auth Flash / FRP / partition read or generic Qualcomm servicing, not a validated bootloader unlock.

## 1. Commercial tool catalog: HONOR 70 entry is not a bootloader-unlock claim

The public UnlockTool model catalogue lists **Huawei Honor 70 — FNE-AN00 | FNE-NX9 — Snapdragon 778G+ 5G** with the following capabilities:

- Erase FRP
- Testpoint
- Flash
- Factory Reset
- Auth Flash
- Change OEMINFO
- Backup OEMINFO
- Erase HNID

It does **not** list an explicit “Unlock Bootloader” capability for this Honor 70 entry. The page states that it is a mirror of UnlockTool's list, was updated 2 September 2026, and points to the vendor live list as authoritative.

Source: https://www.unlocktool.me/supported-models (HONOR 70 entry).

Interpretation: a model being listed for Auth Flash or FRP operations does not mean the tool performs a persistent bootloader unlock. A catalogue is also not a successful test report for this exact C431 build.

## 2. Octoplus release notes: loaders and bootloader unlock are separate features

Octoplus Huawei Tool v1.3.5 release notes (8 August 2024) list Qualcomm loaders for HONOR 70 FNE-AN00 and FNE-NX9. The separate “Added Unlock Bootloader” list in the same release note names Huawei P60 Pro, Mate 50 and Mate 50 Pro — not HONOR 70.

Source: https://octopusbox.com/eng/news/details/1031

Interpretation: support for a Qualcomm loader or service connection must not be read as proof of the separate bootloader-unlock feature. This release note does not establish a C431 unlock path.

## 3. Recent FNE-NX9 Auth Flash log: reads, no unlock result

A public GSMForum resource, titled “DUMP Unlocktool Honor 70 FNE-NX9 8.0.0.292 (C185E7R2P1),” exposes an UnlockTool 2026.12.09.0 log. It reports “Auth Flash,” successful authentication, Firehose connection, partition-map retrieval and software-information readout. The displayed target build is C185E7R2P1, not this handset's C431E4R3P1.

Source: https://gsmforum.ru/resources/honor-70-fne-nx9.31743/

The visible log does not show:
- a bootloader-unlock operation;
- a persistent lock-state transition;
- a Keymaster persistent-state write result;
- an authenticated RPMB write;
- a post-reboot UNLOCKED state.

Interpretation: this is evidence of a reported authenticated servicing/read session on another FNE-NX9 regional build. It is not an unlock success report.

## 4. Manufacturer channels

HONOR Serbia currently publishes the following support channels:
- Phone: **0800 210 208**
- Email: **rs.support@honor.com**
- Hours: Monday–Friday, 09:00–18:00, excluding public holidays.

Source: https://www.honor.com/rs/support/

The public support page does not advertise a bootloader-unlock code service. That absence does not prove an unpublished exception is impossible; the exact FNE-NX9 C431 build should be raised with HONOR support and the answer obtained in writing.

Huawei's official community has repeatedly said its own bootloader unlock-code application service ended on **25 July 2018**. This is useful historical context for the Huawei-side legacy code service, but must not be overgeneralized into a definitive statement about every separate HONOR support process.

Source: https://consumer.huawei.com/en/community/details/topicId-183915/

## 5. Exact-target engineering status

The target-specific firmware work remains the strongest available evidence:
- The ABL's ordinary Fastboot unlock handler consumes an FRP-derived allow permission; that is not the persistent unlocked state.
- The HONOR `hwdog_certify` RSA-2048-PSS route belongs to the special FRP permission service; it is not demonstrated as a direct Keymaster/RPMB write credential.
- The XBL VerifiedBoot provider has runtime-selected backends. The live SCM selector for this handset has not been measured.
- In the secure backend, KM41 `0x202` / `0x203` are the protected device-state read/write pair. The static firmware audit does not establish that the previous live attempt successfully completed the persistent write.
- The available FNE-AN00 GhostLock project is temporary-root research for different exact kernel releases. It is not a persistent bootloader-unlock method and is not verified for this C431 kernel.

See:
- [Exact C431 trust-boundary map](2026-12-12-fne-trust-boundary-hwdog-frp-vbrw-km41-rpmb.md)
- [GhostLock and Auth Flash compatibility triage](2026-12-12-public-ghostlock-and-edl-service-compatibility.md)

## 6. Practical next step that does not assume an unsupported unlock exists

Ask HONOR Serbia the following, quoting the exact regional model and build, and request a written answer:

> I own an HONOR 70 FNE-NX9, EEA region, firmware 8.0.0.290(C431E4R3P1). Does HONOR provide an official bootloader-unlock authorization/token or an authorized service procedure that changes the persistent bootloader lock state for this exact model and build? I am not asking for FRP/account removal or ordinary firmware flashing. Please confirm whether this capability exists and, if it does, provide the official process and eligibility requirements.

If HONOR confirms there is no official path, then the public commercial evidence reviewed here still does not identify a validated FNE-NX9 C431 permanent-unlock service. Do not purchase a service on the basis of “Auth Flash”, “FRP”, “Testpoint” or “supported model” labels alone.

## Scope and evidence discipline

This is a public-source capability audit plus static source cross-reference. No new phone command, EDL session, testpoint access, partition write, FRP modification, RPMB operation, token workaround or exploit was executed. No permanent bootloader unlock is claimed.
