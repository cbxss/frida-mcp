"""Runs the Java tools against a real desktop JVM, which frida-java-bridge also supports.

This covers the agent's Java code, but not Android itself: the Android classes in
tests/java are stand-ins, and android_ssl_pinning_disable needs Dalvik.

Needs a JDK 11 or 17 in JAVA_HOME, plus what test_live.py needs.
"""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from frida_mcp import android, files, hooks
from frida_mcp.agent import get_agent_source, get_java_bridge_source
from frida_mcp.device import connect
from frida_mcp.session import registry

JAVA_HOME = Path(os.environ.get("JAVA_HOME", "/nonexistent"))
SOURCES = Path(__file__).parent / "java"
APP = "demo.App"

if sys.platform != "linux":
    pytest.skip("needs Linux", allow_module_level=True)
try:
    release = (JAVA_HOME / "release").read_text()
    get_agent_source()
    get_java_bridge_source()
except FileNotFoundError as e:
    pytest.skip(str(e), allow_module_level=True)
if not any(f'JAVA_VERSION="{v}.' in release for v in (11, 17)):
    pytest.skip("frida-java-bridge supports JDK 11 and 17, not this JAVA_HOME", allow_module_level=True)


@pytest.fixture(scope="module")
def classes(tmp_path_factory):
    out = tmp_path_factory.mktemp("classes")
    subprocess.run([JAVA_HOME / "bin/javac", "-d", out, *SOURCES.rglob("*.java")], check=True)
    return out


@pytest.fixture
def app(classes, monkeypatch):
    monkeypatch.setattr("frida_mcp.device.ensure_selinux_permissive", lambda device_id: "skipped")
    proc = subprocess.Popen([JAVA_HOME / "bin/java", "-Xint", "-cp", classes, APP], stdout=subprocess.PIPE, text=True)
    assert proc.stdout.readline() == "ready\n"
    connect(str(proc.pid), device_id="local")
    yield
    # Killed first: a JVM hangs when Frida unloads a script that has Java hooks.
    proc.kill()
    proc.communicate()
    registry.close_all()


def wait_for_message(text):
    for _ in range(50):
        for message in hooks.get_hook_messages()["messages"]:
            if text in str(message.get("payload")):
                return message["payload"]
        time.sleep(0.1)
    pytest.fail(f"no hook message contains {text!r}")


def test_inspect(app):
    assert set(android.android_search_classes("demo.app")) >= {APP}
    assert set(android.android_list_methods(APP)) == {"add", "flip", "fail", "main"}
    assert any("flip(byte[])" in m for m in android.dump_class(APP)["methods"])
    assert [i["class"] for i in android.heap_search(APP)["instances"]] == [APP]
    assert android.android_get_current_activity() == "demo.App$MainActivity"
    assert android.run_java(f"Java.use('{APP}').add(20, 22)") == 42
    assert hooks.run_script(f"Java.perform(() => send(Java.use('{APP}').add(1, 2)))") == {"messages": [3]}


def test_unknown_names_are_errors(app):
    for call in (android.android_list_methods, android.dump_class, android.heap_search):
        with pytest.raises(Exception, match="no/Such"):
            call("no.Such")
    with pytest.raises(Exception, match="Method not found: demo.App.nope"):
        android.android_hook_method(APP, "nope")


def test_hooks(app):
    android.android_hook_method(APP, "add", dump_backtrace=True)
    payload = wait_for_message("demo.App.add(2, 3)")
    assert "at demo.App.main" in payload
    assert payload.endswith("=> 5")
    android.android_hook_method(APP, "flip")
    assert wait_for_message("App.flip") == "[HOOK] demo.App.flip(bytes[2]:01ff) => bytes[2]:817f"
    android.android_hook_method(APP, "fail")
    assert "threw java.lang.IllegalStateException: boom" in wait_for_message("App.fail")


def test_files(app, tmp_path):
    data = bytes(range(256)) * 40
    (tmp_path / "data.bin").write_bytes(data)
    (tmp_path / "text.txt").write_text("línea uno\nline two\n", encoding="utf-8")

    assert {f["name"]: f["size"] for f in files.file_ls(str(tmp_path))} == {"data.bin": 10240, "text.txt": 20}
    assert files.file_read(str(tmp_path / "text.txt")) == "línea uno\nline two"
    assert files.file_download(str(tmp_path / "data.bin"), str(tmp_path / "copy.bin"))["size"] == len(data)
    assert (tmp_path / "copy.bin").read_bytes() == data
