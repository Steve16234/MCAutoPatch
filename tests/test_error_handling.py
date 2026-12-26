"""Regression tests for network, filesystem, and build failure handling."""
import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests
import AutoBuild as build


def response(chunks=(), status=200, headers=None, data=None):
    r = Mock()
    r.status_code = status
    r.headers = headers or {}
    r.json.return_value = data
    if status >= 400:
        r.raise_for_status.side_effect = requests.HTTPError(
            "sensitive signed URL", response=r
        )
    r.iter_content.return_value = iter(chunks)
    r.__enter__ = Mock(return_value=r)
    r.__exit__ = Mock(return_value=False)
    return r


def version_info(version="1.2.3", both=True):
    links = {"ARMv7": "https://example.test/s/arm"}
    if both:
        links["ARMv8"] = "https://example.test/s/arm64"
    return {"version_all": version, "link": {"OneDrive": links}}


class ErrorHandlingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.log = io.StringIO()
        self.addCleanup(self.log.close)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(contextlib.redirect_stdout(self.log))
        stack.enter_context(patch.object(build.time, "sleep"))

    def test_retry_transient_http_then_success(self):
        with patch.object(build.requests, "request", side_effect=[
            response(status=503), response(data={"ok": True})
        ]) as request:
            result = build.request_json("GET", "https://example.test", "测试")
        self.assertEqual(result, {"ok": True})
        self.assertEqual(request.call_count, 2)

    def test_http_403_does_not_retry_or_leak_url(self):
        with patch.object(build.requests, "request", return_value=response(status=403)) as request:
            with self.assertRaisesRegex(build.BuildError, "HTTP 403") as err:
                build.request_json("GET", "https://example.test", "测试")
        self.assertEqual(request.call_count, 1)
        self.assertNotIn("sensitive signed URL", str(err.exception))

    def test_invalid_json_and_version_are_rejected(self):
        invalid = response()
        invalid.json.side_effect = ValueError("bad json")
        with patch.object(build.requests, "request", return_value=invalid) as request:
            with self.assertRaisesRegex(build.BuildError, "JSON"):
                build.request_json("GET", "https://example.test", "测试")
            self.assertEqual(request.call_count, 1)
        for value in (None, [], {"message": ["bad"]}, version_info(""), version_info("1\n2")):
            with self.subTest(value=value), self.assertRaises(build.BuildError):
                build.parse_version_info(value)
        self.assertEqual(build.parse_version_info(version_info())["version_all"], "1.2.3")

    def test_share_response_requires_valid_url(self):
        with patch.object(build, "request_json", return_value={"status": 200, "message": [{"o_link": "file:///tmp/x"}]}):
            with self.assertRaisesRegex(build.BuildError, "链接无效"):
                build.get_openlist_url("share")

    def test_stream_retry_removes_partial_file(self):
        dest = self.root / "file.so"
        first = response(headers={"content-length": "4"})
        def broken_chunks():
            yield b"ab"
            raise requests.exceptions.ChunkedEncodingError("断开")
        first.iter_content.return_value = broken_chunks()
        with patch.object(build.requests, "get", side_effect=[first, response([b"abcd"])]) as get:
            build.download_file("https://example.test/file.so", dest, expected_size=4)
        self.assertEqual(get.call_count, 2)
        self.assertEqual(dest.read_bytes(), b"abcd")
        self.assertFalse(dest.with_name("file.so.part").exists())

    def test_invalid_download_preserves_existing_file(self):
        dest = self.root / "file.so"
        dest.write_bytes(b"previous")
        with patch.object(build.requests, "get", return_value=response([b"ab"])):
            with self.assertRaisesRegex(build.BuildError, "大小不一致"):
                build.download_file("https://example.test/file.so", dest, expected_size=4)
        self.assertEqual(dest.read_bytes(), b"previous")
        self.assertFalse(dest.with_name("file.so.part").exists())

    def test_invalid_zip_preserves_previous_download(self):
        dest = self.root / "original.apk"
        dest.write_bytes(b"previous")
        with patch.object(build.requests, "get", return_value=response([b"not zip"])):
            with self.assertRaisesRegex(RuntimeError, "ZIP"):
                build.download_file("https://example.test/app.apk", dest, validate_zip=True)
        self.assertEqual(dest.read_bytes(), b"previous")
        self.assertFalse(dest.with_name("original.apk.part").exists())

    def test_so_cache_keeps_old_on_failure(self):
        cache = self.root / "so_patch"
        cache.mkdir()
        old = cache / "old.so"
        old.write_bytes(b"old")
        def fail(assets, dest):
            (dest / "partial.so").write_bytes(b"partial")
            raise build.BuildError("下载失败")
        with patch.object(build, "download_so_assets", side_effect=fail):
            with self.assertRaises(build.BuildError):
                build.refresh_so_cache([{}], cache)
        self.assertEqual(old.read_bytes(), b"old")
        self.assertEqual(list(self.root.iterdir()), [cache])

    def test_so_cache_replaces_only_after_success(self):
        cache = self.root / "so_patch"
        cache.mkdir()
        (cache / "old.so").write_bytes(b"old")
        def succeed(assets, dest):
            (dest / "new.so").write_bytes(b"new")
            return 1
        with patch.object(build, "download_so_assets", side_effect=succeed):
            self.assertEqual(build.refresh_so_cache([{}], cache), 1)
        self.assertEqual((cache / "new.so").read_bytes(), b"new")
        self.assertFalse((cache / "old.so").exists())

    def test_state_invalid_and_atomic_save(self):
        state = self.root / "state.json"
        with patch.object(build, "STATE_FILE", state):
            state.write_text("[]")
            with self.assertRaises(build.BuildError):
                build.load_state()
            build.save_state({"so_tag": "v1", "apk_versions": {"stable": "1"}})
            self.assertEqual(build.load_state()["apk_versions"], {"stable": "1"})
            with patch.object(Path, "replace", side_effect=OSError("disk error")):
                with self.assertRaises(build.BuildError):
                    build.save_state({"so_tag": "v2"})
            self.assertEqual(build.load_state()["so_tag"], "v1")
            self.assertEqual(list(self.root.iterdir()), [state])

    def test_failed_command_does_not_print_password(self):
        args = ["apksigner", "--ks-pass", "pass:secret123"]
        with patch.object(build.subprocess, "run", side_effect=subprocess.CalledProcessError(2, args)):
            with self.assertRaisesRegex(build.BuildError, "exit=2") as err:
                build.run_checked(args, stage="签名")
        self.assertNotIn("secret123", str(err.exception))

    def test_failed_version_and_build_do_not_publish_or_advance_state(self):
        state = self.root / "state.json"
        original = {"so_tag": "", "apk_versions": {"stable": "old", "beta": "old"}}
        state.write_text(json.dumps(original))
        cache = self.root / "so_patch"
        cache.mkdir()
        (cache / "cached.so").write_bytes(b"old")
        gho = self.root / "output.txt"
        def fake_build(**kwargs):
            if kwargs["abi"] == "ARMv8":
                raise subprocess.CalledProcessError(1, ["apksigner", "pass:secret123"])
            result = kwargs["out_dir"] / "arm_patch.apk"
            result.parent.mkdir(parents=True, exist_ok=True)
            result.write_bytes(b"test result")
            return result
        with contextlib.ExitStack() as stack:
            for name, value in {
                "STATE_FILE": state, "DIST_DIR": self.root / "dist",
                "WORK_DIR": self.root / "build", "SO_PATCH_DIR": cache, "SO_REPO": "",
            }.items():
                stack.enter_context(patch.object(build, name, value))
            stack.enter_context(patch.dict(os.environ, {"GITHUB_OUTPUT": str(gho), "GITHUB_ACTIONS": "true"}))
            stack.enter_context(patch.object(build, "ensure_keystore"))
            stack.enter_context(patch.object(build, "_check_apktool"))
            stack.enter_context(patch.object(build, "fetch_version_info", side_effect=[
                version_info(), build.BuildError("beta 接口故障")
            ]))
            stack.enter_context(patch.object(build, "build_one", side_effect=fake_build))
            self.assertEqual(build.main(), 1)
        self.assertEqual(json.loads(state.read_text()), original)
        self.assertFalse(gho.exists())
        self.assertNotIn("secret123", self.log.getvalue())
        self.assertIn("::error::", self.log.getvalue())
        self.assertIn("部分构建失败", self.log.getvalue())

    def test_main_reports_unexpected_disk_error(self):
        with patch.object(build, "_main", side_effect=OSError("disk full")):
            self.assertEqual(build.main(), 1)
        self.assertIn("disk full", self.log.getvalue())

    def test_successful_build_writes_outputs_and_state(self):
        state = self.root / "state.json"
        cache = self.root / "so_patch"
        cache.mkdir()
        (cache / "cached.so").write_bytes(b"cached")
        output = self.root / "outputs"
        def fake_build(**kwargs):
            file = kwargs["out_dir"] / f'{kwargs["abi"]}_patch.apk'
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(b"fake")
            return file
        with contextlib.ExitStack() as stack:
            for name, value in {
                "STATE_FILE": state, "DIST_DIR": self.root / "dist",
                "WORK_DIR": self.root / "work", "SO_PATCH_DIR": cache, "SO_REPO": "",
            }.items():
                stack.enter_context(patch.object(build, name, value))
            stack.enter_context(patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}))
            stack.enter_context(patch.object(build, "ensure_keystore"))
            stack.enter_context(patch.object(build, "_check_apktool"))
            stack.enter_context(patch.object(build, "fetch_version_info", return_value=version_info()))
            stack.enter_context(patch.object(build, "build_one", side_effect=fake_build))
            self.assertEqual(build.main(), 0)
        self.assertEqual(json.loads(state.read_text())["apk_versions"], {"stable": "1.2.3", "beta": "1.2.3"})
        self.assertIn("release_tag_stable=v1.2.3-stable", output.read_text())
        self.assertIn("release_tag_beta=v1.2.3-beta", output.read_text())


if __name__ == "__main__":
    unittest.main()
