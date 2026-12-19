"""Public indicators of Android packers / protectors ("jiagu").

Collected from well-known, publicly documented artifacts (file names of the
protector runtime and the stub Application class that replaces the real
one). A match is a strong hint, not proof.
"""

from __future__ import annotations

# exact basename (lib/**, assets/**) -> protector
FILE_NAMES: dict[str, str] = {
    # Qihoo 360 Jiagu
    "libjiagu.so": "360 Jiagu",
    "libjiagu_x86.so": "360 Jiagu",
    "libjiagu_a64.so": "360 Jiagu",
    "libjiagu_x64.so": "360 Jiagu",
    "libjiagu_art.so": "360 Jiagu",
    "libprotectClass.so": "360 Jiagu",
    # Bangcle / SecNeo
    "libsecexe.so": "Bangcle",
    "libsecmain.so": "Bangcle",
    "libsecpreload.so": "Bangcle",
    "libDexHelper.so": "Bangcle",
    "libDexHelper-x86.so": "Bangcle",
    "bangcle_classes.jar": "Bangcle",
    # Ijiami
    "libexecmain.so": "Ijiami",
    "ijiami.dat": "Ijiami",
    "ijiami.ajm": "Ijiami",
    # Baidu
    "libbaiduprotect.so": "Baidu",
    "baiduprotect.jar": "Baidu",
    "baiduprotect1.jar": "Baidu",
    # Alibaba
    "libmobisec.so": "Alibaba",
    # NetEase Yidun
    "libnesec.so": "NetEase Yidun",
    "libNetHTProtect.so": "NetEase Yidun",
    # Others
    "libAPKProtect.so": "APKProtect",
    "libkwscmm.so": "Kiwisec",
    "libkwscr.so": "Kiwisec",
    "libkwslinker.so": "Kiwisec",
    "libx3g.so": "Dingxiang",
    "libchaosvmp.so": "Naga",
    "libddog.so": "Naga",
    "libfdog.so": "Naga",
    "libcovault.so": "AppSealing",
    "libcovault-appsec.so": "AppSealing",
    "libLIAPPEgg.so": "LIAPP",
    "classes.dex.dat": "DexProtector",
    "dp.arm.so.dat": "DexProtector",
    "dp.arm-v7.so.dat": "DexProtector",
    "dp.arm-v8.so.dat": "DexProtector",
    "dp.x86.so.dat": "DexProtector",
}

# basename prefix -> protector
FILE_PREFIXES: dict[str, str] = {
    "libshella-": "Tencent Legu",
    "libshellx-": "Tencent Legu",
    "libdexprotector": "DexProtector",
}

# Stub Application classes (dotted Java names)
STUB_CLASSES: dict[str, str] = {
    "com.stub.StubApp": "360 Jiagu",
    "com.tencent.StubShell.TxAppEntry": "Tencent Legu",
    "com.secneo.apkwrapper.ApplicationWrapper": "Bangcle",
    "s.h.e.l.l.S": "Ijiami",
    "com.baidu.protect.StubApplication": "Baidu",
    "com.ali.mobisecenhance.StubApplication": "Alibaba",
    "com.netease.nis.wrapper.MyApplication": "NetEase Yidun",
}

# Asset extensions that are expected to be compressed / high entropy
COMPRESSED_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".zip", ".gz", ".xz", ".bz2", ".7z",
    ".mp3", ".mp4", ".ogg", ".m4a", ".aac", ".opus", ".webm", ".mkv", ".flac",
    ".ttf", ".otf", ".woff", ".woff2", ".pdf", ".br", ".lz4", ".zst", ".tflite",
    ".pak", ".obb", ".bundle", ".unity3d", ".assets", ".ress", ".resource",
}


def match_file(basename: str) -> str | None:
    if basename in FILE_NAMES:
        return FILE_NAMES[basename]
    for prefix, name in FILE_PREFIXES.items():
        if basename.startswith(prefix):
            return name
    return None
