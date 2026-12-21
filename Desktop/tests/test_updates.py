"""Exercise the owner-only update bridge and signed distribution contract without network or keys."""

import base64
import io
import subprocess
import time

import pytest

from scripts import sparkle
from scripts.prepare_updates import enclosure_signature, identity


def test_update_preferences_and_checks_are_owner_only(client, runtime, owner, monkeypatch):
    path = "/api/native/updates"
    calls = []

    def native(operation, arguments=None):
        calls.append((operation, arguments))
        return {"available": True, "accepted": True}

    monkeypatch.setattr(runtime.native, "call", native)
    choice = {"channel": "preview", "mode": "automatic"}
    assert client.get(path).status_code == 401
    assert client.post(path, json=choice).status_code == 401
    assert client.post(path + "/check", json={}).status_code == 401
    for extra in ({"channel": "nightly"}, {"mode": "always"}, {"url": "https://example.org/"}):
        assert client.post(path, headers=owner, json={**choice, **extra}).status_code == 422
    assert client.post(path + "/check", headers=owner, json={"url": "invalid"}).status_code == 422
    assert not calls
    assert client.get(path, headers=owner).status_code == 200
    assert calls == [("update_status", None)]
    assert client.post(path, headers=owner, json=choice).status_code == 200
    assert calls[-1] == ("update_preferences", choice)
    assert client.post(path + "/check", headers=owner, json={}).status_code == 200
    assert calls[-1] == ("update_check", None)
    monkeypatch.setattr(runtime.native, "call", lambda *_: {"accepted": False})
    assert client.post(path, headers=owner, json=choice).status_code == 409
    assert client.post(path + "/check", headers=owner, json={}).status_code == 409
    runtime.native.connected = False
    assert client.get(path, headers=owner).json() == {"available": False}


def test_install_only_forwards_the_expected_build_from_the_owner(client, runtime, owner, monkeypatch):
    path = "/api/native/updates/install"
    calls = []

    def native(operation, arguments):
        calls.append((operation, arguments))
        return {"accepted": arguments == {"build": "23"} and len(calls) == 1}

    monkeypatch.setattr(runtime.native, "call", native)
    body = {"build": "23"}
    assert client.post(path, json=body).status_code == 401
    for invalid in ({}, {**body, "path": "/tmp/ADR.app"}, {**body, "url": "https://example.org/"},
                    *({"build": val} for val in (23, True, "", "0", "01", "-1", "23\n", "1" * 20))):
        assert client.post(path, json=invalid, headers=owner).status_code == 422
    assert not calls
    assert client.post(path, json=body, headers=owner).json() == {"accepted": True}
    assert calls == [("update_install", body)]
    assert client.post(path, json=body, headers=owner).status_code == 409
    assert client.post(path, json={"build": "22"}, headers=owner).status_code == 409
    runtime.native.connected = False
    assert client.post(path, json=body, headers=owner).status_code == 409
    assert len(calls) == 3


def test_only_explicit_restart_may_skip_recent_activity(client, runtime, owner):
    def readiness():
        status = client.get("/api/status", headers=owner).json()
        return status["update_safe"], status["update_idle"]

    assert readiness() == (True, True)
    ticket, _ = runtime.hook_approvals.acquire(time.monotonic() + 30)
    assert readiness() == (False, False)
    runtime.hook_approvals.release(ticket)
    with runtime.enrollment_lock:
        assert readiness() == (False, False)
    with runtime.vault_migration_lock:
        assert readiness() == (False, False)
    assert readiness() == (True, True)
    event = {"harness": "claude", "decision": "pass", "reason": "synthetic", "tool": "Read"}
    headers = {"Authorization": "Bearer " + runtime.hook_token}
    assert client.post("/api/hooks/events", headers=headers, json=event).status_code == 200
    assert readiness() == (True, False)


def test_signed_distribution_only_and_arch_binding():
    key = base64.b64encode(bytes(range(32))).decode()
    info = {"CFBundleIdentifier": "org.adr.Desktop", "ADRBuildChannel": "distribution",
            "ADRSourceRevision": "a" * 40, "CFBundleVersion": "42", **sparkle.update_metadata("arm64", key)}
    assert identity(info, "arm64") == ("42", "a" * 40, key)
    assert not info["SUEnableAutomaticChecks"] and not info["SUAutomaticallyUpdate"]
    assert info["SURequireSignedFeed"] and info["SUVerifyUpdateBeforeExtraction"]
    with pytest.raises(ValueError):
        identity(info, "x86_64")
    for change in ({"ADRBuildChannel": "development"}, {"SURequireSignedFeed": False},
                   {"CFBundleVersion": "01"}, {"SUPublicEDKey": ""}, {"SUAllowsPackageUpdates": True}):
        with pytest.raises(ValueError):
            identity({**info, **change}, "arm64")


def test_unexpected_sparkle_archive_is_not_extracted(tmp_path, monkeypatch):
    response = io.BytesIO(b"not the pinned release")
    response.url = sparkle.DOWNLOAD
    monkeypatch.setattr(sparkle.urllib.request, "urlopen", lambda *args, **kwargs: response)
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: pytest.fail("unexpected extraction"))
    with pytest.raises(ValueError, match="checksum"):
        sparkle.fetch_sparkle(tmp_path / "vendor")


def test_generated_feed_bound_to_adr_and_exact_asset(tmp_path):
    xml = tmp_path / "feed.xml"
    feed = '''<rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle"><channel>
        <sparkle:bundleIdentifier>org.adr.Desktop</sparkle:bundleIdentifier>
        <item><sparkle:version>42</sparkle:version>
        <enclosure url="https://example.org/app.zip" length="123" sparkle:edSignature="synthetic"/>
        </item></channel></rss>'''
    args = (xml, "42", "https://example.org/app.zip", 123)
    xml.write_text(feed)
    assert enclosure_signature(*args) == "synthetic"
    for text in ("42", "123", "app.zip", "org.adr.Desktop", "synthetic"):
        xml.write_text(feed.replace(text, ""))
        with pytest.raises(ValueError):
            enclosure_signature(*args)
