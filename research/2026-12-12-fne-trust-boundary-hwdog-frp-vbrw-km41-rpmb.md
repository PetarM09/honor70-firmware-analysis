# 2026-12-12 — Exact C431 trust-boundary map: HONOR FRP token vs VerifiedBoot / KM41 / RPMB

**Target:** HONOR 70 FNE-NX9, EEA C431, MagicOS 8.0.0.290(C431E4R3P1), Android 14, kernel `5.4.295-qgki-ga2d8945339ca`.

**Method/status:** read-only reconstruction from the supplied device handoff and source-pinned original EEA ABL, XBL `VerifiedBootDxe`, KM41 and signed HMT Board Firehose reports. Static paths are mapped; the live SCM selector and the original unlock transaction remain unknown. No new EDL/Fastboot/QSEE/RPMB operation or persistent unlock occurred.

## Main conclusion

The phrase “trust boundary” refers to two different boundaries:

1. **HONOR RSA-2048-PSS certification boundary** — authorizes the special `oem frp-unlock` path which sets the FRP-derived OEM-unlock permission.
2. **Qualcomm TrustZone/QSEE/Keymaster boundary** — controls protected persistent device-state access when XBL's `VerifiedBootDxe` selects its secure backend.

The HONOR token path is not itself an RPMB lock-state write credential. FRP permission, ABL local state and persistent device lock state must remain separate in every report.

## 1. HONOR `hwdog_certify` / RSA token path

The supplied exact-device ABL handoff reports this separate LinuxLoader subsystem:

- `hwdog_certify` / `oem frp-unlock`.
- Challenge/response names: `getvar:rescue_get_updatetoken`, `generate_token`, `get_token_hmac`, and `&token=`.
- Verification path: `verify_certify_sign_data` (reported RVA `0x16DE8`), `get_tlv_sign`, `sec_rsa_pss_verify`, `password_PBK_SHA256_RSA_check`.
- Descriptor: `RSA-2048-PSS,0x1001,0x1002,0x1003,0x1004,0x1005`.
- TLV fields reported: `sn`, `rand`, `rdphone`, `version`.
- Successful verification calls `oem_frp_unlock` → `oem_erase_frp_partition`, reported to set the FRP allow bit.

The handoff reports **no RSA/PSS/token check on ordinary `flashing unlock`**. That handler consumes the already initialized FRP-derived permission field. The token is therefore an OEM authorization for the FRP service route, not a demonstrated direct RPMB write authorization.

## 2. Ordinary FRP permission and ABL gate

The repository's [original FRP/VBRwDevice analysis](unlock-path-frp-vbrw-findings.md) records:

- `flashing unlock` at ABL RVA `0x25C04` passes request `1` to common handler `0x27850`; `flashing lock` passes `0`.
- ABL reads/compares its local state around `0x433A8` → `0x13008`.
- The unlock branch checks field `0x1CDFD8`.
- The initializer reads the GPT partition named `frp` and copies bit 0 of its last byte to that ABL field.

This is an **allow/permission gate**, not proof that the persistent device lock state is already UNLOCKED. `sys.oem_unlock_allowed` is also not proof that the backing FRP/persistent-data byte was successfully written.

## 3. ABL → XBL `VerifiedBootDxe` → SCM backend selection

The original signed XBL contains `VerifiedBootDxe`, PE SHA-256:

`f7a2778d20067ebe97a4be7fdd2bb79a06456b8ddb07ab8a37c63951ec1c0c55`

The provider GUID is `8e5eff91-21b6-47d3-af2b-c15a01e020ec`. ABL's `VBRwDevice` wrapper calls the provider's READ/WRITE method; the original provider function `FUN_0000153C` distinguishes operation 0 (READ) from operation 1 (WRITE).

The repository's [VerifiedBootDxe audit](verifiedbootdxe-lock-state-analysis.md) traces its security-state query to SCM/SIP call `0x02000604` and reports this static selector:

```text
(state & 0x8703) == 0  -> secure QSEE / Keymaster backend
otherwise              -> direct devinfo block-I/O backend
```

A second mask `0x8723` participates in the fallback decision after a secure read failure. The 0x20 difference is a static code observation, not a measured device state or an unlock technique.

**Unresolved:** the FNE-NX9's live SCM state during the previous attempt has not been measured. It is therefore not proven that every device-state access on this handset necessarily selected RPMB; the provider contains secure Keymaster/RPMB and direct `devinfo` paths selected at runtime.

## 4. QSEE / KM41 protected boundary

The original EEA KM41 command mapping identifies:

| ID | Original meaning | Important distinction |
|---|---|---|
| `0x202` | `READ_KM_DEVICE_STATE` | Protected pre-read |
| `0x203` | `WRITE_KM_DEVICE_STATE` | Protected persistent device-state write |
| `0x204` | `MILESTONE_CALL` | Separate milestone operation |
| `0x208` | Runtime boot-state / `is_unlocked` reporting | Not persistent state WRITE |
| `0x10E` | `DELETE_ALL_KEYS` | Separate key-deletion/wipe path |

Both `0x202` and `0x203` invoke the common `qsee_is_sw_fuse_blown(1)` helper. The analyzed code proceeds only when the helper call succeeds and the returned state says the software milestone is not blown. Error `-15` can represent either fuse-check failure or a reported blown state; it does not reveal which happened on the handset.

For the secure-backed WRITE, original XBL first sends `0x202`, checks the QSEE transport result and reply status, and only then sends `0x203`. It checks the transport result and reply status for `0x203` as well. A Fastboot `OKAY`, recovery wipe or key-deletion request does not prove that `0x203` succeeded.

The API called a **software milestone fuse** in the KM41 audit must not automatically be equated with Qualcomm hardware QFPROM/eFuse secure-boot or anti-rollback fuses. The live result and persistence semantics have not been measured on this phone.

The provider's separate vtable `+0x30` method is verified to send `0x10E` (`DELETE_ALL_KEYS`), not `0x203`.

## 5. What the signed Firehose audit establishes

The repository's [EDL/Firehose/RPMB audit](2026-11-12-edl-write-firehose-rpmb-options-complete-audit.md) analyzed two signed HMT Board programmers; it is **not** a fresh capture of the exact retail C431 EDL session.

For those examined binaries, the source-backed results are:

- 15 registered XML callbacks, including `read`, `program`, `patch`, `erase`, `firmwarewrite`, and `fixgpt`.
- No standard registered `peek` or `poke` callback.
- `patch` is ordinary sector read-modify-write in the selected storage path; it is not proof of arbitrary RAM access or authenticated RPMB writes.
- `firmwarewrite` updates storage-device firmware; `fixgpt` repairs GPT.
- `UFS RPMB ReadWrite Size` is a storage-descriptor diagnostic field, not an RPMB write implementation.
- A secure-monitor query reports Secure Boot status in a logging / storage-information path; no proven XML RAM-write handler uses it as a bypass.

**Limitation:** these findings do not prove every private programmer/service has the same command table. They do show that ordinary UFS `program`/`patch` and an RPMB descriptor string are not evidence of authority over Keymaster's protected device-state API.

Qualcomm's platform documentation describes RPMB as authenticated, access-controlled and replay-protected storage, with authentication material provisioned for use by the TEE. This is why ordinary UFS writes and RPMB authenticated writes belong to different trust domains. This general platform description does not disclose this handset's runtime SCM value or RPMB key.

## 6. What is still unknown

The static evidence does not establish:

1. The actual SCM security-state value during the user's previous unlock attempt.
2. Whether that attempt selected QSEE/RPMB or direct `devinfo`.
3. Whether ABL's local equality check skipped a new `VBRwDevice` WRITE.
4. Whether the event reached the UI `0x202`, the second pre-write `0x202`, and `0x203`.
5. Whether the software milestone helper failed or reported a blown state.
6. Whether an authenticated `0x203` write was accepted and persisted.

The last known live state remains LOCKED / verified-boot GREEN. Offline analysis cannot reconstruct the missing event-specific runtime result.

## Safe scope for further work

Continue with static provenance checks, source-level parity comparisons, and review of already-collected, user-redacted logs from the original transaction. Do not infer the live SCM value from the static mask, and do not treat the Android property, FRP bit, wipe, `0x208`, or Firehose sector write as proof of persistent unlock.

This report deliberately excludes EDL write instructions, testpoint layouts, Firehose command sequences, raw secure-state offsets, token-generation workarounds, or methods to bypass the signature/milestone gates.

**Bottom line:** `hwdog_certify` RSA-2048-PSS gates the FRP permission service. The separate persistent lock-state path is ABL → XBL `VerifiedBootDxe` → SCM-selected backend → (when secure) QSEE/KM41 `0x202/0x203` → authenticated RPMB. The Firehose commands examined so far do not establish authority over that second boundary.
