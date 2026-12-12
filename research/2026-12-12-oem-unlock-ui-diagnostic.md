# 2026-12-12 — FNE-NX9 OEM-unlock UI and read-only signal audit

**Target:** HONOR 70 FNE-NX9, EEA C431, MagicOS 8.0.0.290 (reported build 8.0.0.290C431E4R3P1), Android 14, kernel 5.4.295-qgki-ga2d8945339ca.

**Status:** Diagnostic research only. No setting was changed, no partition was read or written, no Fastboot command was sent, and no exploit was attempted.

## Executive finding

The remaining low-risk question from the device handoff is whether the Android Developer Options screen exposes **OEM unlocking**, and whether it is shown as on/off or disabled. That observation helps identify the Android-side permission state, but it cannot by itself establish that the bootloader can transition to the persistent UNLOCKED state.

Keep three separate facts distinct:

1. **OEM-unlock permission** — Android / FRP state indicating whether an unlock request may be permitted.
2. **Fastboot request acceptance** — whether the locked ABL exposes and accepts the relevant command.
3. **Persistent bootloader state** — the secure device state stored through the VerifiedBoot / Keymaster path and confirmed after reboot.

The stock C431 ABL analysis says the standard flashing-unlock path reads the allow field populated from bit 0 of the last byte of the FRP partition. The state transition is a separate operation through the QCOM VerifiedBoot protocol. The HONOR-signed FRP-unlock credential path is also separate. See [the existing FRP/VBRwDevice analysis](unlock-path-frp-vbrw-findings.md) and the supplied device handoff.

## What the Android reference implementation tells us

The AOSP Settings controller currently:

- exposes the preference only when the device property **ro.oem_unlock_supported** is set to **1**;
- obtains the permission state from **OemLockManager.isOemUnlockAllowed()**;
- separately checks whether the bootloader is already unlocked;
- enables the control only when the device is not already unlocked and carrier / device-policy restrictions permit it;
- runs a keyguard / confirmation flow before enabling the user permission.

Source: [AOSP OemUnlockPreferenceController.java](https://android.googlesource.com/platform/packages/apps/Settings/+/refs/heads/main/src/com/android/settings/development/OemUnlockPreferenceController.java).

AOSP's PersistentDataBlockService implementation also provides an important warning. In that implementation, **ro.frp.pst** identifies the persistent-data partition; the service reads the OEM-unlock flag from the last byte and writes the flag to that byte. However, it sets **sys.oem_unlock_allowed** in a finally block after the write attempt. Therefore, that property can reflect the requested value even if the underlying write failed.

Source: [AOSP PersistentDataBlockService.java](https://android.googlesource.com/platform/frameworks/base/+/b05b4511e2b53d13ded60c40812d5a88098b2e2f/services/core/java/com/android/server/PersistentDataBlockService.java), especially doSetOemUnlockEnabledLocked() and doGetOemUnlockEnabled().

**Important limitation:** these are AOSP reference sources, not proof that every MagicOS 8.0.0.290 Settings screen follows the exact same controller or summary text. The original HONOR firmware analysis is the authority for the ABL's FRP gate; the actual on-screen state and its framework-to-vendor mapping remain to be observed on this handset.

## Target-specific facts already in the repository

- The original LinuxLoader reads the FRP-derived allow field before proceeding with the standard unlock operation.
- The allow field is sourced from bit 0 of the final FRP byte.
- The later secure state write is not equivalent to setting the FRP allow bit.
- KM41 command 0x203 is the protected device-state write path and is fuse-gated in the analyzed original firmware.
- KM41 0x208 reports runtime boot state; it is not evidence of a persistent bootloader unlock.
- Previous EDL writes to FRP, OEMINFO and devinfo did not unlock the handset. Do not repeat them without a new, independently verified causal mechanism.
- The last owner-reported live state in the repository was flash locked = 1, verified-boot state = green, vbmeta device state = locked. This is a prior observation, not a new reading from 2026-12-12.

See [GhostLock-to-persistent-unlock evidence gates](2026-11-12-ghostlock-to-persistent-unlock-evidence-gates.md): static kernel evidence, runtime triggerability, privilege transition, secure-state effect and persistent unlock are separate evidence levels.

## Read-only collection added

The companion script [collect_fne_oem_unlock_signals_readonly.py](../tools/collect_fne_oem_unlock_signals_readonly.py) reads only:

- model, device code, build incremental and kernel release (and refuses to continue if they do not match this exact target);
- whether ro.frp.pst is configured (the raw partition path is discarded);
- normalized values of sys.oem_unlock_allowed and ro.oem_unlock_supported;
- ro.boot.flash.locked, ro.boot.verifiedbootstate and ro.boot.vbmeta.device_state.

It does **not** read the FRP byte, any partition contents, RPMB, OEMINFO or devinfo. It does not call su, invoke Fastboot, issue futex syscalls, toggle Developer Options, reboot, flash or write to the phone. The JSON output is written only to the computer.

Run from the repository root:

```bash
python3 tools/collect_fne_oem_unlock_signals_readonly.py \
  --out "$HOME/Downloads/HONOR70_OEM_UNLOCK_SIGNALS_READONLY.json"
```

On Windows PowerShell:

```powershell
py -3 tools/collect_fne_oem_unlock_signals_readonly.py `
  --out "$HOME\Downloads\HONOR70_OEM_UNLOCK_SIGNALS_READONLY.json"
```

The script's regression tests are in tests/test_collect_fne_oem_unlock_signals_readonly.py and run with:

```bash
python -m unittest discover -s tests -p "test_collect_fne_oem_unlock_signals_readonly.py" -v
```

## Manual screen observation still needed

On the phone, open **Settings → System & updates → Developer options** (the exact MagicOS menu grouping can differ). Find **OEM unlocking** and observe it only. **Do not tap the switch and do not accept any confirmation.**

Record these four items:

1. Is the OEM unlocking row present?
2. If present, is the switch ON or OFF?
3. Is the control enabled/clickable or greyed out?
4. What exact summary or warning text is displayed below it?

Use one of these compact states in the observation report:

- `missing`
- `visible / enabled / OFF`
- `visible / enabled / ON`
- `visible / disabled (grey)`

If a summary mentions SIM lock, carrier/network restrictions, administrator policy or connectivity, include that exact text. A screenshot is optional; text is sufficient.

## How to interpret the result without overclaiming

| Observation | What it supports | What it does not prove |
|---|---|---|
| Row missing | This Settings build does not expose the option in that location, or a support/configuration condition hides it. | It does not prove the FRP bit is 0, nor prove that no other supported OEM path exists. |
| Visible, greyed out | The UI currently considers the control unavailable. The summary may identify a policy, carrier or other restriction. | It does not identify which exact ABL / Keymaster gate will fail. |
| Visible, enabled, OFF | Android's UI reports the user permission as off. | It does not by itself prove the physical FRP byte or explain whether the switch can successfully persist a change. |
| Visible, enabled, ON | Stronger evidence that Android's OEM-unlock permission API reports permission enabled. | It does not prove ABL command availability, successful Keymaster 0x203, RPMB state change, or persistent UNLOCKED after reboot. |

The script's **sys.oem_unlock_allowed** value is only corroborating metadata. If it says true while the screen says OFF, or while the phone remains locked, treat that as a discrepancy to investigate—not as proof that the partition write succeeded. Likewise, **ro.frp.pst configured** only indicates that a framework persistent-data path is declared; it does not establish the on-disk byte value or the service's ability to write.

## Next evidence gate

Combine the read-only JSON with the on-screen observation. If the UI reports ON, the next question is whether the exact C431 ABL exposes the relevant Fastboot command in the handset's current locked mode; the existing repository reports that at least one unlock-ability query is rejected by a pre-handler allowlist. If the UI reports OFF or disabled, first understand the Android-side restriction and the actual framework/OEM service route. In either case, do not infer success from a property, a UI switch, a command response, or a recovery wipe. A permanent unlock claim still requires a separately verified persistent state transition and an UNLOCKED state after reboot.

**Conclusion as of 2026-12-12:** no verified owner-unlock path has yet been demonstrated. This update narrows the next diagnostic question while preserving the separation between Android permission, ABL command policy and protected persistent lock state.
