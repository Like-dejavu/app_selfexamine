"""M1 自测：解析契约 §9 清单 T1–T8 + 组件/资源政策/URL 线索等。"""

from __future__ import annotations

import time
import zipfile

from app.parser import ApkParser, normalize_text
from app.parser.axml import parse_axml
from tests.apk_builder import (
    E,
    SIMPLE_POLICY,
    TRAD_POLICY,
    baseline_manifest,
    build_apk,
    build_dex,
    encode_axml,
)


def _sdk(facts, cat_id):
    return next((s for s in facts.sdk_candidates if s.category_id == cat_id), None)


def test_baseline_complete_two_permissions_and_policy(workdir):
    apk = build_apk(workdir / "base.apk", entries={"assets/privacy_policy.html": SIMPLE_POLICY.encode("utf-8")})
    facts = ApkParser().parse(apk)
    assert facts.meta.static_completeness == "complete"
    assert facts.meta.package_name == "com.demo.app"
    assert facts.meta.version_name == "1.4.2"
    assert facts.meta.version_code == 142
    assert facts.meta.min_sdk == 24 and facts.meta.target_sdk == 34
    assert facts.meta.size_bytes == apk.stat().st_size
    assert len(facts.meta.sha256) == 64
    assert [p.name for p in facts.permissions] == ["READ_CONTACTS", "ACCESS_FINE_LOCATION"]
    assert [p.subject for p in facts.permissions] == ["contacts", "location_precise"]
    assert facts.permissions[0].sensitivity == "high" and facts.permissions[0].source == "manifest"
    assert facts.policy.found is True
    assert facts.policy.source == "assets"
    assert facts.policy.raw_path == "assets/privacy_policy.html"
    assert facts.policy.char_count == len(facts.policy.text) >= 200
    assert facts.policy.is_simple_chinese is True
    assert facts.policy.chunkable is True and facts.policy.image_only is False
    assert facts.policy.encoding == "utf-8"
    assert any(c["source"] == "assets" and c["score"] == 0.95 and c["raw_path"] == "assets/privacy_policy.html" for c in facts.policy_candidates)
    assert facts.warnings == []
    assert isinstance(facts.parse_ms, int)


def test_components_exported_tristate_and_meta(workdir):
    apk = build_apk(workdir / "c.apk", entries={"assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8")})
    facts = ApkParser().parse(apk)
    assert len(facts.components) == 2
    act = next(c for c in facts.components if c.kind == "activity")
    assert act.name == "com.demo.app.MainActivity"
    assert act.exported is True
    assert act.intent_filter_count == 1
    assert act.meta_data_keys == ["demo.KEY"]
    svc = next(c for c in facts.components if c.kind == "service")
    assert svc.name == "com.igexin.sdk.PushService" and svc.exported is False
    assert svc.meta_data_keys == ["XG_V2_ACCESS_ID"]


def test_t2_hardening_libjiagu_marks_partial(workdir):
    apk = build_apk(
        workdir / "hard.apk",
        entries={
            "assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8"),
            "lib/arm64-v8a/libjiagu.so": b"\x7fELF" + b"\x00" * 100,
        },
    )
    facts = ApkParser().parse(apk)
    assert facts.meta.static_completeness == "partial"
    assert "libjiagu.so" in facts.meta.hardening_note
    assert any("可能不完整" in w for w in facts.warnings)
    assert facts.native_libs[0].name == "libjiagu.so" and facts.native_libs[0].abi == "arm64-v8a"
    h = _sdk(facts, "hardening")
    assert h is not None
    assert h.channels == ["native_libs"] and h.hit_count == 1 and h.confidence == "medium"
    assert h.declares_obligation is False
    # 权限照常列出
    assert len(facts.permissions) == 2


def test_t3_missing_policy_found_false(workdir):
    apk = build_apk(workdir / "nopolicy.apk")
    facts = ApkParser().parse(apk)
    assert facts.meta.static_completeness == "complete"
    assert facts.policy.found is False
    assert facts.policy.source == "absent"
    assert facts.policy.image_only is False
    assert facts.policy_candidates == []


def test_t4_policy_is_png_image_only(workdir):
    apk = build_apk(workdir / "img.apk", entries={"assets/privacy_policy.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 64})
    facts = ApkParser().parse(apk)
    assert facts.policy.image_only is True
    assert facts.policy.found is True
    assert facts.policy.source == "assets"
    assert facts.policy.raw_path == "assets/privacy_policy.png"
    assert facts.policy.char_count == 0 and facts.policy.text == ""
    assert facts.policy.chunkable is False


def test_t5_dex_sdk_string_ads_one_channel_medium(workdir):
    dex = build_dex(["Landroid/app/Activity;", "com.bytedance.sdk.openadsdk.TTAdSdk", "com.example.helper", "Ldemo/Foo;"])
    apk = build_apk(
        workdir / "ads.apk",
        entries={"android_asset_placeholder": b"x", "classes.dex": dex, "assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8")},
    )
    facts = ApkParser().parse(apk)
    assert facts.dex_count == 1
    assert facts.meta.static_completeness == "complete"
    assert "com.bytedance.sdk.openadsdk.TTAdSdk" in facts.dex_feature_strings
    ads = _sdk(facts, "ads")
    assert ads is not None
    assert ads.channels == ["dex_strings"] and ads.hit_count == 1 and ads.confidence == "medium"
    assert ads.matched_patterns == ["com.bytedance.sdk"]
    assert ads.declares_obligation is True
    from app.mapping import load_mappings

    assert ads.subjects == list(load_mappings().sdk_categories["ads"].subjects)
    assert "device_id" in ads.subjects


def test_three_channel_merge_critical(workdir):
    # 加固类别同时命中三路：组件名（含 libDexHelper 字样的壳服务）+ native 库 + dex 字符串
    manifest = E(
        "manifest",
        {"package": "com.demo.app", "versionCode": 1, "versionName": "1.0"},
        E("uses-sdk", {"minSdkVersion": 23, "targetSdkVersion": 33}),
        E("uses-permission", {"name": "android.permission.READ_CONTACTS"}),
        E(
            "application",
            {"label": "Demo"},
            E("service", {"name": "com.demo.libDexHelper.ShellService", "exported": False}),
        ),
    )
    dex = build_dex(["libDexHelper.Entry", "Landroid/app/Activity;"])
    apk = build_apk(
        workdir / "shell.apk",
        manifest=manifest,
        entries={
            "classes.dex": dex,
            "lib/armeabi-v7a/libDexHelper.so": b"\x7fELF",
            "assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8"),
        },
    )
    facts = ApkParser().parse(apk)
    h = _sdk(facts, "hardening")
    assert h is not None
    assert set(h.channels) == {"manifest_components", "native_libs", "dex_strings"}
    assert h.hit_count == 3 and h.confidence == "critical"
    assert h.matched_patterns == ["libDexHelper"]
    assert h.declares_obligation is False
    assert facts.meta.static_completeness == "partial"
    assert "libDexHelper.so" in facts.meta.hardening_note


def test_two_channel_push_high_confidence(workdir):
    dex = build_dex(["com.igexin.sdk.PushService", "Landroid/app/Activity;"])
    apk = build_apk(
        workdir / "push.apk",
        entries={"classes.dex": dex, "assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8")},
    )
    facts = ApkParser().parse(apk)
    push = _sdk(facts, "push_thirdparty")
    assert push is not None
    assert push.channels == ["manifest_components", "dex_strings"]
    assert push.hit_count == 2 and push.confidence == "high"
    assert push.matched_patterns == ["com.igexin"]
    assert push.subjects == ["device_id", "app_list"]
    assert push.declares_obligation is True


def test_t6_corrupt_zip_unparseable(workdir):
    bad = workdir / "bad.apk"
    bad.write_bytes(b"this is definitely not a zip file")
    facts = ApkParser().parse(bad)
    assert facts.meta.static_completeness == "unparseable"
    assert facts.meta.path == str(bad)
    assert facts.warnings and "zip" in facts.warnings[0].lower()
    assert facts.policy.found is False
    assert facts.permissions == []


def test_missing_or_broken_manifest_unparseable(workdir):
    p = workdir / "nomanifest.apk"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("classes.dex", b"dex\n035\x00")
    f1 = ApkParser().parse(p)
    assert f1.meta.static_completeness == "unparseable"
    assert any("AndroidManifest" in w for w in f1.warnings)

    p2 = workdir / "badmanifest.apk"
    with zipfile.ZipFile(p2, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00garbage")
    f2 = ApkParser().parse(p2)
    assert f2.meta.static_completeness == "unparseable"
    assert any("AndroidManifest" in w for w in f2.warnings)


def test_axml_roundtrip_root_attrs():
    root = parse_axml(encode_axml(baseline_manifest()))
    assert root.name == "manifest"
    assert root.attrs["package"] == "com.demo.app"
    assert root.attrs["versionCode"] == 142
    assert root.find("uses-sdk").attrs["targetSdkVersion"] == 34
    assert root.find("application").find("activity").attrs["exported"] is True


def test_t7_twenty_mb_package_parse_fast(workdir):
    import os

    big = os.urandom(20 * 1024 * 1024)  # 不可压缩，保证 APK 实际体积 ≥20 MB
    t0 = time.perf_counter()
    apk = build_apk(
        workdir / "big.apk",
        entries={"assets/blob.bin": big, "assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8")},
    )
    facts = ApkParser().parse(apk)
    wall_ms = (time.perf_counter() - t0) * 1000
    assert facts.meta.size_bytes >= 20 * 1024 * 1024
    assert facts.parse_ms <= 10000
    assert wall_ms <= 10000
    assert facts.policy.found is True
    assert facts.meta.static_completeness == "complete"


def test_t8_traditional_policy_not_simple_chinese(workdir):
    apk = build_apk(workdir / "trad.apk", entries={"assets/privacy_policy.html": TRAD_POLICY.encode("utf-8")})
    facts = ApkParser().parse(apk)
    assert facts.policy.found is True
    assert len(facts.policy.text) >= 200
    assert facts.policy.is_simple_chinese is False


def test_gb18030_encoding_detected(workdir):
    apk = build_apk(workdir / "gb.apk", entries={"assets/privacy_policy.txt": SIMPLE_POLICY.encode("gb18030")})
    facts = ApkParser().parse(apk)
    assert facts.policy.found is True
    assert facts.policy.encoding == "gb18030"
    assert "本隐私政策说明" in facts.policy.text
    assert facts.policy.is_simple_chinese is True


def test_strings_resource_policy(workdir):
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n'
        f'  <string name="privacy_policy">{SIMPLE_POLICY}</string>\n'
        '  <string name="app_name">Demo</string>\n</resources>'
    )
    apk = build_apk(workdir / "str.apk", entries={"res/values/strings.xml": xml.encode("utf-8")})
    facts = ApkParser().parse(apk)
    assert facts.policy.found is True
    assert facts.policy.source == "string_resource"
    assert facts.policy.raw_path == "res/values/strings.xml"
    assert any(c["source"] == "string_resource" and c["score"] == 0.8 for c in facts.policy_candidates)


def test_inline_html_low_score_candidate(workdir):
    html = (
        "<html><head><title>隐私政策</title></head><body><h1>个人信息保护政策</h1>"
        "<p>" + "我们收集和使用您的个人信息用于提供本服务。" * 12 + "</p></body></html>"
    )
    apk = build_apk(workdir / "inline.apk", entries={"assets/about.html": html.encode("utf-8")})
    facts = ApkParser().parse(apk)
    assert facts.policy.found is True
    assert facts.policy.source == "inline_html"
    assert any(c["source"] == "inline_html" and c["score"] == 0.7 for c in facts.policy_candidates)
    assert "<p>" not in facts.policy.text and "&" not in facts.policy.text


def test_remote_url_hint_not_fetched(workdir):
    apk = build_apk(
        workdir / "url.apk",
        entries={"assets/readme.txt": "详见 https://example.com/privacy-policy.html 。".encode("utf-8")},
    )
    facts = ApkParser().parse(apk)
    assert facts.policy.found is False
    assert facts.policy.source == "remote_url_hint"
    assert facts.policy.url_hints == ["https://example.com/privacy-policy.html"]
    assert any(c["source"] == "remote_url_hint" and c["score"] == 0.4 for c in facts.policy_candidates)
    # text 为空；未发起网络请求（无网络依赖，仅验证线索只记录）
    assert facts.policy.text == "" and facts.policy.char_count == 0


def test_unknown_permission_and_max_sdk_source(workdir):
    manifest = E(
        "manifest",
        {"package": "com.demo.app", "versionCode": 1, "versionName": "1.0"},
        E("uses-sdk", {"minSdkVersion": 23, "targetSdkVersion": 33}),
        E("uses-permission", {"name": "com.demo.app.permission.PUSH"}),
        E("uses-permission", {"name": "android.permission.READ_CALENDAR", "maxSdkVersion": 28}),
        E("uses-permission", {"name": "android.permission.WRITE_CALENDAR"}),
        E("application", {"label": "Demo"}),
    )
    apk = build_apk(workdir / "perm.apk", manifest=manifest)
    facts = ApkParser().parse(apk)
    by = {p.name: p for p in facts.permissions}
    assert by["com.demo.app.permission.PUSH"].subject == ""
    assert by["com.demo.app.permission.PUSH"].group == "UNKNOWN"
    assert by["com.demo.app.permission.PUSH"].source == "manifest"
    assert by["READ_CALENDAR"].source == "manifest_max_sdk"
    assert by["READ_CALENDAR"].subject == "calendar"
    assert by["WRITE_CALENDAR"].source == "manifest"
    assert any("未收录权限 1 项" in w for w in facts.warnings)


def test_res_raw_policy_score(workdir):
    apk = build_apk(workdir / "raw.apk", entries={"res/raw/privacy_notice.txt": SIMPLE_POLICY.encode("utf-8")})
    facts = ApkParser().parse(apk)
    assert facts.policy.found is True and facts.policy.source == "res_raw"
    assert any(c["source"] == "res_raw" and c["score"] == 0.9 for c in facts.policy_candidates)


def test_policy_over_200kb_truncated(workdir):
    long_text = (SIMPLE_POLICY + "\n") * 3000
    raw = long_text.encode("utf-8")
    assert len(raw) > 200 * 1024
    apk = build_apk(workdir / "long.apk", entries={"assets/privacy_policy.txt": raw})
    facts = ApkParser().parse(apk)
    assert facts.policy.found is True
    assert facts.policy.truncated is True
    assert facts.policy.char_count == 200 * 1024
    assert any("截断" in w for w in facts.warnings)


# ── 解压读取上限（dex / manifest / 文本资源 / 累计预算）：超限只降级为 partial，不抛异常 ──


def _dex_apk(workdir, name, extra=None):
    dex = build_dex(["Landroid/app/Activity;", "com.bytedance.sdk.openadsdk.TTAdSdk", "Ldemo/Foo;"])
    entries = {"classes.dex": dex, "assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8")}
    entries.update(extra or {})
    return build_apk(workdir / name, entries=entries)


def test_default_caps_leave_normal_apk_complete(workdir):
    apk = _dex_apk(workdir, "normal_caps.apk")
    facts = ApkParser().parse(apk)
    assert facts.meta.static_completeness == "complete"
    assert "com.bytedance.sdk.openadsdk.TTAdSdk" in facts.dex_feature_strings
    assert facts.policy.found is True and facts.warnings == []


def test_oversize_dex_is_skipped_and_marked_partial(workdir):
    apk = _dex_apk(workdir, "bigdex.apk")
    facts = ApkParser(max_dex_bytes=16).parse(apk)
    assert facts.dex_count == 1
    assert facts.dex_feature_strings == []
    assert facts.meta.static_completeness == "partial"
    assert any("dex 超过单文件上限" in w and "classes.dex" in w for w in facts.warnings)
    # 其余部分照常解析：清单权限与政策正文仍在
    assert [p.name for p in facts.permissions] == ["READ_CONTACTS", "ACCESS_FINE_LOCATION"]
    assert facts.policy.found is True


def test_oversize_manifest_is_skipped_and_marked_partial(workdir):
    apk = _dex_apk(workdir, "bigman.apk")
    facts = ApkParser(max_manifest_bytes=8).parse(apk)
    assert facts.meta.static_completeness == "partial"
    assert facts.meta.package_name == "" and facts.permissions == [] and facts.components == []
    assert facts.policy.found is False
    assert any("AndroidManifest.xml 超过单文件上限" in w for w in facts.warnings)
    assert len(facts.meta.sha256) == 64 and facts.meta.size_bytes == apk.stat().st_size


def test_oversize_text_resource_is_skipped_and_marked_partial(workdir):
    xml = ('<resources><string name="privacy_policy">' + "我们收集并保护您的个人信息。" * 40 + "</string></resources>").encode("utf-8")
    apk = build_apk(workdir / "bigstr.apk", entries={
        "res/values/strings.xml": xml,
        "assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8"),
    })
    # 不设上限时 strings.xml 是政策候选
    base = ApkParser().parse(apk)
    assert base.meta.static_completeness == "complete"
    assert any(c["source"] == "string_resource" for c in base.policy_candidates)
    facts = ApkParser(max_text_entry_bytes=32).parse(apk)
    assert facts.meta.static_completeness == "partial"
    assert not any(c["source"] == "string_resource" for c in facts.policy_candidates)
    assert any("文本资源超过单文件上限" in w and "strings.xml" in w for w in facts.warnings)
    assert facts.policy.found is True  # 仍回退到 assets 内的政策正文


def test_total_decompression_budget_stops_reading_and_marks_partial(workdir):
    apk = _dex_apk(workdir, "budget.apk")
    with zipfile.ZipFile(apk) as zf:
        manifest_len = len(zf.read("AndroidManifest.xml"))
    # 预算只够读清单：清单事实照常给出；此后的 dex / 资源全部跳过并标记 partial
    facts = ApkParser(max_total_uncompressed_bytes=manifest_len + 8).parse(apk)
    assert facts.meta.package_name == "com.demo.app"
    assert facts.meta.static_completeness == "partial"
    assert facts.dex_feature_strings == [] and facts.policy.found is False
    assert sum("累计解压超过上限" in w for w in facts.warnings) == 1  # 只提示一次，不刷屏
    # 预算连清单都读不下：不崩溃，整体 partial
    tiny = ApkParser(max_total_uncompressed_bytes=16).parse(apk)
    assert tiny.meta.static_completeness == "partial"
    assert tiny.permissions == [] and tiny.policy.found is False
    assert any("累计解压超过上限" in w for w in tiny.warnings)
    assert len(tiny.meta.sha256) == 64 and tiny.meta.size_bytes == apk.stat().st_size


def test_normalize_html_entities_and_spaces():
    out = normalize_text("<p>&nbsp;本政策&emsp;说明</p>\n\n\n\n<p>第二段&#12290;</p>", is_html=True)
    assert "本政策 说明" in out
    assert "第二段。" in out
    assert "\n\n\n" not in out and "\u3000" not in out and "&nbsp;" not in out
