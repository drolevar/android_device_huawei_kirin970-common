#!/usr/bin/env -S PYTHONPATH=../../../tools/extract-utils python3
#
# SPDX-FileCopyrightText: The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#

from extract_utils.fixups_blob import (
    blob_fixup,
    blob_fixups_user_type,
)
from extract_utils.fixups_lib import (
    lib_fixups,
)
from extract_utils.main import (
    ExtractUtils,
    ExtractUtilsModule,
)
from extract_utils.module import (
    PinnedFileProcessResult,
)
from extract_utils.utils import (
    Color,
    color_print,
    file_path_sha1,
)

namespace_imports = [
    'hardware/huawei',
]

blob_fixups: blob_fixups_user_type = {
    'vendor/etc/init/android.hardware.drm@1.2-service.widevine.rc': blob_fixup()
        # Preserve the stock /vendor/preavs/bin/hw/... launch path for teecd
        # CA-name auth (via a symlink to /vendor/bin/hw/...), drop the obsolete
        # /system/bin/move_widevine_data.sh helper, and drop LD_LIBRARY_PATH so
        # Bionic's vendor linker namespace resolves /vendor/lib directly.
        .regex_replace(
            r'(?m)^[ \t]+start[ \t]+vendor\.move_data_sh[ \t]*\r?\n',
            '',
        )
        .regex_replace(
            r'(?m)^service[ \t]+vendor\.move_data_sh[ \t]+/system/bin/move_widevine_data\.sh[ \t]*\r?\n'
            r'(?:[ \t]+[^\s\r\n][^\r\n]*(?:\r?\n|$))*(?:[ \t]*\r?\n)?',
            '',
        )
        .regex_replace(
            r'(?m)^[ \t]+setenv[ \t]+LD_LIBRARY_PATH[ \t]+/vendor/preavs/lib[ \t]*(?:\r?\n|$)',
            '',
        ),
    'vendor/etc/init/android.hardware.media.omx@1.0-service.rc': blob_fixup()
        # Replace legacy cgroup v1 writepid paths with task_profiles for init_verifier.
        .regex_replace(
            r'(?m)^([ \t]+)writepid[ \t]+/dev/cpuset/foreground/tasks[ \t]+/dev/stune/foreground/tasks[ \t]+/dev/blkio/foreground/tasks[ \t]*$',
            r'\1task_profiles ProcessCapacityHigh',
        ),
    'vendor/etc/init/vendor.huawei.hardware.biometrics.fingerprint@2.2-service.rc': blob_fixup()
        .regex_replace(
            r'(?<!    interface vendor\.huawei\.hardware\.biometrics\.fingerprint@2\.1::IExtBiometricsFingerprint default\n)    interface vendor\.huawei\.hardware\.biometrics\.fingerprint@2\.2::IExtBiometricsFingerprint default',
            r'    interface android.hardware.biometrics.fingerprint@2.1::IBiometricsFingerprint default\n'
            r'    interface vendor.huawei.hardware.biometrics.fingerprint@2.1::IExtBiometricsFingerprint default\n'
            r'    interface vendor.huawei.hardware.biometrics.fingerprint@2.2::IExtBiometricsFingerprint default',
        ),
    'vendor/etc/init/rild.rc': blob_fixup()
        .regex_replace(
            r'(?<!on property:vendor\.rilprops_ready=1\n    start vendor\.ril-daemon\n\n)(service vendor\.ril-daemon /vendor/bin/hw/rild)',
            r'on property:vendor.rilprops_ready=1\n    start vendor.ril-daemon\n\n\1',
        )
       .regex_replace(
            r'(\n    capabilities BLOCK_SUSPEND NET_ADMIN NET_RAW)(?!\n    disabled\b)',
            r'\1\n    disabled',
        ),
    (
        'vendor/lib64/hw/hwcomposer.kirin970.so',
        'vendor/lib/hw/hwcomposer.kirin970.so',
    ): blob_fixup()
        .replace_needed('libui.so', 'libui-v29.so'),
    (
        'vendor/lib64/libhiview.so',
        'vendor/lib/libhiview.so',
    ): blob_fixup()
        .replace_needed('libjsoncpp.so', 'libjsoncpp-v30.so'),
    'vendor/lib64/libSmartAE.so': blob_fixup()
        .patch_file('fixups/smartae.py', need_tmp_dir=False),
    (
        'vendor/lib64/libAndroidNN.so',
        'vendor/lib64/libBestShot.so',
        'vendor/lib64/libDocBeauty.so',
        'vendor/lib64/libFNFD.so',
        'vendor/lib64/libFNFFD.so',
        'vendor/lib64/libFNFR.so',
        'vendor/lib64/libFaceBeautyMeiwo.so',
        'vendor/lib64/libHW_BShutter.so',
        'vendor/lib64/libHW_BShutterRaw.so',
        'vendor/lib64/libHwDocDetection.so',
        'vendor/lib64/libLaserSelfCali.so',
        'vendor/lib64/libOpenCLFoundation.so',
        'vendor/lib64/libSR_opencl.so',
        'vendor/lib64/libSmartAE.so',
        'vendor/lib64/libVideoDenoise.so',
        'vendor/lib64/libdavinci_acore.so',
        'vendor/lib64/libdcamera_disptodepth.so',
        'vendor/lib64/libfairlight.so',
        'vendor/lib64/libfairlight_ai.so',
        'vendor/lib64/libfairlight_ipu.so',
        'vendor/lib64/libhdr.so',
        'vendor/lib64/libhdr_acore.so',
        'vendor/lib64/libhiview.so',
        'vendor/lib64/libimedia_filters.so',
        'vendor/lib64/libipu.so',
        'vendor/lib64/libmefdsp.so',
        'vendor/lib64/libmorpho_effect_library5.so',
        'vendor/lib64/libmotionEstimation.so',
        'vendor/lib64/libmrc_cg_ldc.so',
        'vendor/lib64/libmrc_cg_niceFood.so',
        'vendor/lib64/libmrc_cg_postprocess.so',
        'vendor/lib64/librawhdr.so',
        'vendor/lib64/libslf_cf.so',
        'vendor/lib64/libtrans_depth_code.so',
        'vendor/lib64/libvenuscropimageface.so',
    ): blob_fixup()
        .replace_needed('libstdc++.so', 'libstdc++_vendor.so'),
    (
        'vendor/lib/libOMX.hisi.media.common.so',
        'vendor/lib64/libOMX.hisi.media.common.so',
    ): blob_fixup()
        .add_needed('libui_shim.so'),
    (
        'vendor/lib/egl/libGLES_mali.so',
        'vendor/lib64/egl/libGLES_mali.so',
    ): blob_fixup()
        .clear_symbol_version('AHardwareBuffer_acquire')
        .clear_symbol_version('AHardwareBuffer_allocate')
        .clear_symbol_version('AHardwareBuffer_describe')
        .clear_symbol_version('AHardwareBuffer_getNativeHandle')
        .clear_symbol_version('AHardwareBuffer_release'),
    'vendor/lib64/libdcamera_effect.so': blob_fixup()
        .add_needed('liblog.so'),
    'vendor/bin/gpsdaemon': blob_fixup()
        .add_needed('libshim_libxml2.so'),
    'vendor/bin/CameraDaemon': blob_fixup()
        .add_needed('libshim_camera_tls.so')
        .patch_file('fixups/camera_metadata_undef.py', need_tmp_dir=False),
    (
        'vendor/lib/libril.so',
        'vendor/lib64/libril.so',
    ): blob_fixup()
        .patch_file('fixups/libril_voicereg_v12.py', need_tmp_dir=False),
    (
        'vendor/lib/hw/hicam.hal.bz.so',
        'vendor/lib/libcamera_perftrace.so',
        'vendor/lib64/hw/hicam.hal.bz.so',
        'vendor/lib64/libai_framework.so',
        'vendor/lib64/libai_hcs.so',
        'vendor/lib64/libcamera_perftrace.so',
    ): blob_fixup()
        .replace_needed('libtinyxml2.so', 'libtinyxml2-v29.so'),
    (
        'vendor/bin/iked',
        'vendor/lib64/libai_crypto.so',
    ): blob_fixup()
        .replace_needed('libcrypto.so', 'libcrypto-v29.so'),
    'vendor/bin/hiaiserver': blob_fixup()
        .replace_needed('libtinyxml2.so', 'libtinyxml2-v29.so')
        .replace_needed('libcrypto.so', 'libcrypto-v29.so'),
    'vendor/lib64/libracoon2.so': blob_fixup()
        .remove_needed('libssl.so')
        .remove_needed('libcrypto.so'),
    'system/app/HwIms/HwIms.apk': blob_fixup()
        .patch_file('fixups/build_hwims_apk.py', need_tmp_dir=False),
    'system/app/Mapcon/Mapcon.apk': blob_fixup()
        .patch_file('fixups/build_mapcon_apk.py', need_tmp_dir=False),
}  # fmt: skip

def write_opaque_xml_packages(ctx, _packages_ctx):
    ctx.bp_out.write(
        '\nprebuilt_etc {\n'
        '    name: "observe_config_encryt.xml",\n'
        '    owner: "huawei",\n'
        '    src: "proprietary/vendor/etc/modemConfig/observe_config_encryt.xml",\n'
        '    filename_from_src: true,\n'
        '    sub_dir: "modemConfig",\n'
        '    soc_specific: true,\n'
        '}\n'
        '\nprebuilt_etc {\n'
        '    name: "native_packages.xml",\n'
        '    owner: "huawei",\n'
        '    src: "proprietary/vendor/etc/native_packages.xml",\n'
        '    filename_from_src: true,\n'
        '    soc_specific: true,\n'
        '}\n'
    )
    ctx.product_mk_out.write(
        '\nPRODUCT_PACKAGES += \\\n'
        '    observe_config_encryt.xml \\\n'
        '    native_packages.xml\n'
    )


SIGNED_LINEAGE_APK_DESTS = frozenset(
    {
        'system/app/HwIms/HwIms.apk',
        'system/app/Mapcon/Mapcon.apk',
    }
)


class Kirin970ExtractUtilsModule(ExtractUtilsModule):
    def process_pinned_file(self, file, file_path, restored):
        action = 'restored' if restored else 'found'
        if file.dst in SIGNED_LINEAGE_APK_DESTS and file.fixup_hash is not None:
            pre_fixup_hash = file_path_sha1(file_path)
            if pre_fixup_hash not in (file.hash, file.fixup_hash):
                try:
                    self.fixup_module_file(file, file_path)
                except ValueError as exc:
                    if restored:
                        color_print(
                            f'{file.dst}: {action} APK failed LineageOS normalization ({exc}), trying source',
                            color=Color.YELLOW,
                        )
                        return PinnedFileProcessResult.MISMATCH
                    raise
                post_fixup_hash = file_path_sha1(file_path)
                if post_fixup_hash == file.fixup_hash:
                    color_print(
                        f'{file.dst}: {action} signed LineageOS APK normalized to fixup hash {file.fixup_hash}',
                        color=Color.GREEN,
                    )
                    return PinnedFileProcessResult.MATCH
                if restored:
                    color_print(
                        f'{file.dst}: {action} normalized hash {post_fixup_hash} != {file.fixup_hash}, trying source',
                        color=Color.YELLOW,
                    )
                    return PinnedFileProcessResult.MISMATCH
                raise ValueError(
                    f'{file.dst}: normalized SHA-1 {post_fixup_hash} != expected {file.fixup_hash}'
                )
        return super().process_pinned_file(file, file_path, restored)


module = Kirin970ExtractUtilsModule(
    'kirin970-common',
    'huawei',
    blob_fixups=blob_fixups,
    lib_fixups=lib_fixups,
    namespace_imports=namespace_imports,
    skip_main_proprietary_file=True,
)
module.add_proprietary_file(
    'proprietary-files.txt',
    post_makefile_generation_fn=write_opaque_xml_packages,
)

if __name__ == '__main__':
    utils = ExtractUtils.device(module)
    utils.run()
