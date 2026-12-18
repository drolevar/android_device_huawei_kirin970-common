# SPDX-FileCopyrightText: 2026 The LineageOS Project
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for Kirin 970 LineageOS recovery init, USB gadget, and vendor masks."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
RC_PATH = ROOT / "init/init.recovery.kirin970.rc"
CACHE_CORE_RC_PATH = ROOT / "init/init.cache.core.rc"
FSTAB_PATH = ROOT / "init/fstab.kirin970"
BP_PATH = ROOT / "init/Android.bp"
COMMON_MK_PATH = ROOT / "common.mk"
BOARD_MK_PATH = ROOT / "BoardConfigCommon.mk"


def _parse_services(rc_text: str) -> dict[str, tuple[str, list[str]]]:
    services: dict[str, tuple[str, list[str]]] = {}
    current: str | None = None
    for raw_line in rc_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            if not raw_line.startswith((" ", "\t")):
                current = None
            continue
        if not raw_line.startswith((" ", "\t")):
            if line.startswith("service "):
                parts = line.split()
                current = parts[1]
                services[current] = (" ".join(parts[2:]), [])
            else:
                current = None
        elif current is not None:
            services[current][1].append(line)
    return services


def _parse_actions(rc_text: str) -> dict[str, list[str]]:
    actions: dict[str, list[str]] = {}
    current: str | None = None
    for raw_line in rc_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            if not raw_line.startswith((" ", "\t")):
                current = None
            continue
        if not raw_line.startswith((" ", "\t")):
            if line.startswith("on "):
                current = line
                actions.setdefault(current, [])
            else:
                current = None
        elif current is not None:
            actions[current].append(line)
    return actions


class RecoveryInitTest(unittest.TestCase):
    def test_init_recovery_kirin970_rc_usb_and_symlinks(self) -> None:
        rc_text = RC_PATH.read_text(encoding="utf-8")
        actions = _parse_actions(rc_text)

        self.assertIn("on init", actions)
        self.assertIn("setprop sys.usb.configfs 1", actions["on init"])
        self.assertIn("setprop sys.usb.controller ff100000.dwc3", actions["on init"])

        self.assertIn("on early-fs", actions)
        self.assertIn(
            "symlink /dev/block/platform/ff3c0000.ufs /dev/block/bootdevice",
            actions["on early-fs"],
        )

        self.assertIn("on post-fs", actions)
        self.assertEqual(
            actions["on post-fs"],
            [
                "wait /dev/block/by-name/cache",
                "mkdir /mnt/cache_backing 0755 root root",
                "mount ext4 /dev/block/by-name/cache /mnt/cache_backing noatime nosuid nodev",
                "mkdir /mnt/cache_backing/cache 0770 system cache",
                "mkdir /mnt/cache_backing/cache/recovery 0770 system cache",
                "mount none /mnt/cache_backing/cache /cache bind",
                "restorecon_recursive /cache",
            ],
        )

        for mode in ("adb", "sideload", "fastboot"):
            trigger = f"on property:sys.usb.config={mode} && property:sys.usb.configfs=1"
            self.assertIn(trigger, actions)
            cmds = actions[trigger]
            self.assertIn("write /config/usb_gadget/g1/os_desc/use 1", cmds)
            self.assertIn("write /config/usb_gadget/g1/idVendor 0x${ro.recovery.usb.vid}", cmds)
            self.assertIn("write /sys/devices/virtual/android_usb/android0/port_mode 2", cmds)

    def test_recovery_vendor_service_masks(self) -> None:
        rc_text = RC_PATH.read_text(encoding="utf-8")
        services = _parse_services(rc_text)

        for svc in ("oeminfo_nvm", "teecd", "usb_port"):
            self.assertIn(svc, services)
            cmd, opts = services[svc]
            self.assertEqual(cmd, "/system/bin/true")
            self.assertIn("disabled", opts)
            self.assertIn("oneshot", opts)
            self.assertIn("user root", opts)
            self.assertIn("seclabel u:r:recovery:s0", opts)

    def test_android_bp_and_makefiles(self) -> None:
        bp_text = BP_PATH.read_text(encoding="utf-8")
        self.assertRegex(
            bp_text,
            r'prebuilt_etc\s*\{\s*name:\s*"init\.recovery\.kirin970\.rc"[^}]*sub_dir:\s*"init"[^}]*recovery:\s*true',
        )
        self.assertRegex(
            bp_text,
            r'prebuilt_etc\s*\{\s*name:\s*"init\.cache\.core\.rc"[^}]*sub_dir:\s*"init"[^}]*system_ext_specific:\s*true',
        )

        cache_core_actions = _parse_actions(CACHE_CORE_RC_PATH.read_text(encoding="utf-8"))
        self.assertIn("on post-fs-data", cache_core_actions)
        self.assertIn("mount none /metadata/cache /data/cache bind", cache_core_actions["on post-fs-data"])
        self.assertIn("mkdir /metadata/cache/recovery 0770 system cache", cache_core_actions["on post-fs-data"])

        fstab_lines = [line.split() for line in FSTAB_PATH.read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")]
        self.assertIn(["/mnt/cache_backing/cache", "/cache", "none", "bind", "recoveryonly"], fstab_lines)

        common_mk = COMMON_MK_PATH.read_text(encoding="utf-8")
        for expected in (
            "ro.recovery.usb.vid=12D1",
            "ro.recovery.usb.adb.pid=103A",
            "ro.recovery.usb.fastboot.pid=1057",
        ):
            self.assertIn(expected, common_mk)
        self.assertRegex(common_mk, r"(?m)^\s*fastbootd\s*(?:\\|$)")
        self.assertRegex(common_mk, r"(?m)^\s*init\.recovery\.kirin970\.rc\s*(?:\\|$)")
        self.assertRegex(common_mk, r"(?m)^\s*init\.cache\.core\.rc\s*(?:\\|$)")
        self.assertRegex(
            common_mk,
            r"(?m)^\s*android\.hardware\.health-service\.huawei-recovery\s*(?:\\|$)",
        )

        board_mk = BOARD_MK_PATH.read_text(encoding="utf-8")
        self.assertRegex(
            board_mk,
            r"(?m)^BOARD_HUAWEI_BUILD_RECOVERY_VENDOR\s*:=\s*false\s*$",
        )
        self.assertRegex(
            board_mk,
            r"(?m)^BOARD_RECOVERYIMAGE_PARTITION_SIZE\s*:=\s*33554432\s*$",
        )


if __name__ == "__main__":
    unittest.main()
