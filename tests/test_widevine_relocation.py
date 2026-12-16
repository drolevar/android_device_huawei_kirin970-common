# SPDX-FileCopyrightText: 2026 The LineageOS Project
# SPDX-License-Identifier: Apache-2.0

"""Public synthetic fixtures run through the selected extract-utils implementation.

Put the selected tools/extract-utils on PYTHONPATH. No private capture is needed.
"""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import tempfile
import unittest

from extract_utils.file import File
from extract_utils.module import PinnedFileProcessResult

ROOT = Path(__file__).resolve().parents[1]
MODULE = runpy.run_path(str(ROOT / "extract-files.py"))["module"]
RC = "vendor/etc/init/android.hardware.drm@1.2-service.widevine.rc"
BINARY = "android.hardware.drm@1.2-service.widevine"
MIGRATION = (
    "on property:init.svc.mediadrm=running\n"
    "    mkdir /data/vendor/mediadrm 0770 media mediadrm\n"
    "    start vendor.move_data_sh\n\n"
    "service vendor.move_data_sh /system/bin/move_widevine_data.sh\n"
    "    class late_start\n"
    "    user media\n"
    "    group media mediadrm system\n"
    "    disabled\n    oneshot\n\n"
)
EXPECTED_MIGRATION = (
    "on property:init.svc.mediadrm=running\n"
    "    mkdir /data/vendor/mediadrm 0770 media mediadrm\n\n"
)
ORIGINAL = (
    f"service vendor.drm-widevine-hal-1-2 /vendor/preavs/bin/hw/{BINARY}\n"
    "    class hal\n"
    "    setenv LD_LIBRARY_PATH /vendor/preavs/lib\n"
).encode()
EXPECTED = (
    f"service vendor.drm-widevine-hal-1-2 /vendor/preavs/bin/hw/{BINARY}\n"
    "    class hal\n"
).encode()


class WidevineRelocationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "fixture.rc"

    def apply(self, data):
        self.path.write_bytes(data)
        MODULE.fixup_module_file(File(RC), str(self.path))
        return self.path.read_bytes()

    def test_original_paths_keep_preavs_launch_and_strip_helper_and_ld_library_path(self):
        for newline in (b"\n", b"\r\n"):
            with self.subTest(newline=newline):
                original = (MIGRATION.encode() + ORIGINAL).replace(b"\n", newline)
                expected = (EXPECTED_MIGRATION.encode() + EXPECTED).replace(b"\n", newline)
                actual = self.apply(original)
                self.assertEqual(actual, expected)
                self.assertNotIn(b"/vendor/vendor", actual)
                self.assertNotIn(b"LD_LIBRARY_PATH", actual)
                self.assertNotIn(b"/vendor/preavs/lib", actual)
                self.assertNotIn(b"move_widevine_data.sh", actual)
                self.assertNotIn(b"vendor.move_data_sh", actual)
                self.assertIn(b"mkdir /data/vendor/mediadrm 0770 media mediadrm", actual)
                self.assertEqual(actual.count(b"/vendor/preavs/bin/hw/"), 1)

    def test_repeated_fixup_and_already_relocated_input_are_unchanged(self):
        original = (MIGRATION + ORIGINAL.decode()).encode()
        expected = (EXPECTED_MIGRATION + EXPECTED.decode()).encode()
        self.assertEqual(self.apply(self.apply(original)), expected)
        self.assertEqual(self.apply(expected), expected)

    def test_comments_other_directives_and_longer_paths_are_not_rewritten(self):
        unrelated = (
            "# preavs must remain literal\n"
            f"# service vendor.drm-widevine-hal-1-2 /vendor/preavs/bin/hw/{BINARY}\n"
            "# service vendor.move_data_sh /system/bin/move_widevine_data.sh\n"
            "    setenv OTHER_PATH /vendor/preavs/lib\n"
            "    setenv LD_LIBRARY_PATH /vendor/preavs/lib64\n"
            "    setenv LD_LIBRARY_PATH /vendor/preavs/library\n"
            "    setprop vendor.preavs.state preavs\n"
        ).encode()
        self.assertEqual(self.apply(unrelated + ORIGINAL), unrelated + EXPECTED)

    def pinned_fixture(self):
        original = (MIGRATION + ORIGINAL.decode()).encode()
        expected = (EXPECTED_MIGRATION + EXPECTED.decode()).encode()
        before = hashlib.sha1(original).hexdigest()
        after = hashlib.sha1(expected).hexdigest()
        return File(f"{RC}|{before}|{after}")

    def process_pinned(self, data, restored):
        self.path.write_bytes(data)
        with contextlib.redirect_stdout(io.StringIO()):
            result = MODULE.process_pinned_file(
                self.pinned_fixture(), str(self.path), restored=restored)
        return result, self.path.read_bytes()

    def test_selected_pinned_extraction_accepts_original_and_corrected_backup(self):
        original = (MIGRATION + ORIGINAL.decode()).encode()
        expected = (EXPECTED_MIGRATION + EXPECTED.decode()).encode()
        for data, restored in ((original, False), (expected, True)):
            with self.subTest(restored=restored):
                result, actual = self.process_pinned(data, restored)
                self.assertEqual(result, PinnedFileProcessResult.MATCH)
                self.assertEqual(actual, expected)

    def test_selected_pinned_extraction_rejects_old_malformed_and_stale_backups(self):
        old_output = (MIGRATION.encode() + ORIGINAL).replace(b"preavs", b"vendor")
        stale_relocated = (MIGRATION.encode() + EXPECTED)
        old_vendor_bin = (
            EXPECTED_MIGRATION
            + f"service vendor.drm-widevine-hal-1-2 /vendor/bin/hw/{BINARY}\n"
            + "    class hal\n"
            + "    setenv LD_LIBRARY_PATH /vendor/lib\n"
        ).encode()
        for stale in (old_output, stale_relocated, old_vendor_bin):
            with self.subTest(stale=stale[:40]):
                result, actual = self.process_pinned(stale, restored=True)
                self.assertEqual(result, PinnedFileProcessResult.MISMATCH)
                self.assertEqual(actual, stale)

    def test_inventory_destinations_agree_with_service_and_library_paths(self):
        files = [File(line) for line in (ROOT / "proprietary-files.txt").read_text().splitlines()
                 if line and not line.startswith("#")]
        selected = {file.src: file for file in files}
        self.assertEqual(selected[f"preavs/bin/hw/{BINARY}"].dst,
                         f"vendor/bin/hw/{BINARY}")
        self.assertEqual(
            selected[f"preavs/bin/hw/{BINARY}"].symlinks,
            [f"vendor/preavs/bin/hw/{BINARY}"],
        )
        self.assertEqual(selected["preavs/lib/libwvhidl.so"].dst,
                         "vendor/lib/libwvhidl.so")
        self.assertEqual(selected["preavs/oemcrypto/liboemcrypto.so"].dst,
                         "vendor/lib/liboemcrypto.so")
        self.assertIsNotNone(selected[RC].hash)
        self.assertIsNotNone(selected[RC].fixup_hash)
        self.assertEqual(
            selected["vendor/bin/hw/android.hardware.media.omx@1.0-service"].required,
            ["mediacodec.policy"],
        )
        self.assertEqual(
            selected["vendor/bin/hw/android.hardware.graphics.allocator@2.0-service"].dst,
            "vendor/bin/hw/android.hardware.graphics.allocator@2.0-service",
        )
        self.assertEqual(
            selected["vendor/lib/libdrm_gralloc.so"].dst,
            "vendor/lib/libdrm_gralloc.so",
        )
        self.assertEqual(
            selected["vendor/lib64/libdrm_gralloc.so"].dst,
            "vendor/lib64/libdrm_gralloc.so",
        )
        omx_rc = "vendor/etc/init/android.hardware.media.omx@1.0-service.rc"
        self.assertIsNotNone(selected[omx_rc].hash)
        self.assertIsNotNone(selected[omx_rc].fixup_hash)

    def test_omx_rc_replaces_writepid_with_task_profiles(self):
        omx_rc = "vendor/etc/init/android.hardware.media.omx@1.0-service.rc"
        raw = (
            "service vendor.media.omx /vendor/bin/hw/android.hardware.media.omx@1.0-service\n"
            "    class main\n"
            "    writepid /dev/cpuset/foreground/tasks /dev/stune/foreground/tasks /dev/blkio/foreground/tasks\n"
        ).encode()
        self.path.write_bytes(raw)
        MODULE.fixup_module_file(File(omx_rc), str(self.path))
        actual = self.path.read_text()
        self.assertNotIn("writepid", actual)
        self.assertIn("    task_profiles ProcessCapacityHigh\n", actual)


if __name__ == "__main__":
    unittest.main()
