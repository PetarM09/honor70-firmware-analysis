import json
import unittest
from types import SimpleNamespace

from tools.collect_fne_oem_unlock_signals_readonly import collect, normalized_property_flag


class ReadOnlyOemUnlockCollectorTests(unittest.TestCase):
    def test_normalized_flags(self):
        self.assertEqual(normalized_property_flag("1"), "true")
        self.assertEqual(normalized_property_flag("0"), "false")
        self.assertEqual(normalized_property_flag(""), "unset_or_empty")
        self.assertEqual(normalized_property_flag("yes"), "other_value")

    def test_collects_exact_target_and_redacts_frp_path(self):
        values = {
            ("get-state",): "device",
            ("shell", "getprop", "ro.product.model"): "FNE-NX9",
            ("shell", "getprop", "ro.product.device"): "HNFNE",
            ("shell", "getprop", "ro.build.version.incremental"): "8.0.0.290C431E4R3P1",
            ("shell", "uname", "-r"): "5.4.295-qgki-ga2d8945339ca",
            ("shell", "getprop", "ro.frp.pst"): "/dev/block/by-name/frp",
            ("shell", "getprop", "sys.oem_unlock_allowed"): "1",
            ("shell", "getprop", "ro.oem_unlock_supported"): "1",
            ("shell", "getprop", "ro.boot.flash.locked"): "1",
            ("shell", "getprop", "ro.boot.verifiedbootstate"): "green",
            ("shell", "getprop", "ro.boot.vbmeta.device_state"): "locked",
        }
        calls = []

        def fake_runner(command, **kwargs):
            self.assertEqual(command[0], "adb")
            key = tuple(command[1:])
            calls.append(key)
            return SimpleNamespace(returncode=0, stdout=values[key], stderr="")

        report = collect(fake_runner)
        serialized = json.dumps(report)
        self.assertNotIn("/dev/block/by-name/frp", serialized)
        self.assertTrue(report["signals"]["frp_service_partition_configured"])
        self.assertEqual(report["signals"]["sys_oem_unlock_allowed_property"], "true")
        self.assertEqual(report["signals"]["ro_boot_flash_locked"], "1")
        self.assertEqual(report["interpretation"], "READ_ONLY_DIAGNOSTIC_ONLY_NOT_UNLOCK_PROOF")
        self.assertEqual(report["device_writes"], 0)
        self.assertTrue(all(c[0] == "shell" for c in calls[1:]))
        self.assertEqual(calls[0], ("get-state",))
        self.assertEqual(report["fastboot_commands"], 0)
        self.assertFalse(any("fastboot" in part.lower() for call in calls for part in call))

    def test_refuses_wrong_kernel_before_reading_unlock_properties(self):
        values = {
            ("get-state",): "device",
            ("shell", "getprop", "ro.product.model"): "FNE-NX9",
            ("shell", "getprop", "ro.product.device"): "HNFNE",
            ("shell", "getprop", "ro.build.version.incremental"): "8.0.0.290C431E4R3P1",
            ("shell", "uname", "-r"): "5.4.295-wrong-kernel",
        }
        calls = []

        def fake_runner(command, **kwargs):
            key = tuple(command[1:])
            calls.append(key)
            return SimpleNamespace(returncode=0, stdout=values[key], stderr="")

        with self.assertRaisesRegex(RuntimeError, "mismatch"):
            collect(fake_runner)
        self.assertEqual(len(calls), 5)

    def test_rejects_unauthorized_device(self):
        def fake_runner(command, **kwargs):
            return SimpleNamespace(returncode=0, stdout="unauthorized", stderr="")

        with self.assertRaisesRegex(RuntimeError, "authorized ADB device"):
            collect(fake_runner)


if __name__ == "__main__":
    unittest.main()
