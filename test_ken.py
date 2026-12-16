import contextlib
import json
import http.server
import io
import sys
import socketserver
import tempfile
import threading
import urllib.parse
from pathlib import Path
from unittest import mock

import ken


class DemoHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        query = urllib.parse.urlsplit(self.path).query
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        value = params.get("id", [""])[0]

        if "OR 1=1" in value or "UNION SELECT" in value or "sleep" in value:
            self.send_response(500)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"SQL syntax error detected")
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(f"ok:{value}".encode())

    def log_message(self, *args):
        return


def _start_server():
    httpd = socketserver.TCPServer(("127.0.0.1", 0), DemoHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, port, thread


def test_ken_detects_safe_error_based_pattern():
    httpd, port, thread = _start_server()
    url = f"http://127.0.0.1:{port}/?id=1"
    try:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            results = ken.scan_url(url, techniques=["boolean", "union", "sleep"], timeout=1)
        output = buffer.getvalue()
        assert any(r["status"] == "potential" for r in results)
        assert any(r["name"] == "boolean" for r in results)
        assert "VULNERABLE to boolean SQL injection technique." in output
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_ken_detects_response_differential_for_boolean_injection():
    class DifferentialHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            query = urllib.parse.urlsplit(self.path).query
            params = urllib.parse.parse_qs(query, keep_blank_values=True)
            value = params.get("id", [""])[0]

            if "OR 1=1" in value or "AND 1=1" in value:
                body = "ALERT: injection response variant"
            else:
                body = "normal response"

            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *args):
            return

    httpd = socketserver.TCPServer(("127.0.0.1", 0), DifferentialHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/?id=1"
    try:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            results = ken.scan_url(url, techniques=["boolean"], timeout=1)
        output = buffer.getvalue()
        assert any(r["status"] == "potential" for r in results)
        assert "VULNERABLE to boolean SQL injection technique." in output
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_generic_baseline_error_property_is_not_reported_as_sqli():
    class StableDashboardHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"error":null,"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    httpd = socketserver.TCPServer(("127.0.0.1", 0), StableDashboardHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            results = ken.scan_url(
                f"http://127.0.0.1:{port}/dashboard",
                techniques=["boolean", "error"],
                timeout=1,
            )
        assert all(result["status"] == "not_found" for result in results)
        assert "VULNERABLE" not in buffer.getvalue()
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_json_post_scans_selected_field_and_preserves_other_fields():
    class JsonLoginHandler(http.server.BaseHTTPRequestHandler):
        seen = []

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            request_data = json.loads(body)
            self.seen.append(request_data)
            self.send_response(500 if "OR 1=1" in request_data["username"] else 401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if "OR 1=1" in request_data["username"]:
                self.wfile.write(b'{"detail":"SQL syntax error near username"}')
            else:
                self.wfile.write(b'{"detail":"invalid credentials"}')

        def log_message(self, *args):
            return

    JsonLoginHandler.seen = []
    httpd = socketserver.TCPServer(("127.0.0.1", 0), JsonLoginHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            results = ken.scan_url(
                f"http://127.0.0.1:{port}/api/auth/login/",
                techniques=["error"],
                timeout=1,
                method="POST",
                json_body='{"username":"test@example.invalid","password":"dummy"}',
                parameter="username",
            )
        assert results[0]["status"] == "potential"
        assert results[0]["detail"] == "error"
        assert all(request_data["password"] == "dummy" for request_data in JsonLoginHandler.seen)
        assert "VULNERABLE to error SQL injection technique." in buffer.getvalue()
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_path_parameter_scans_rest_resource_id():
    class CourseApiHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if "OR 1=1" in urllib.parse.unquote(self.path):
                self.send_response(500)
                body = b"SQL syntax error near course id"
            else:
                self.send_response(200)
                body = b"course not found"
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    httpd = socketserver.TCPServer(("127.0.0.1", 0), CourseApiHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            results = ken.scan_url(
                f"http://127.0.0.1:{port}/api/courses/1/",
                techniques=["error"],
                timeout=1,
                path_parameter="1",
            )
        assert results[0]["status"] == "potential"
        assert results[0]["detail"] == "error"
        assert "/api/courses/1%20OR%201%3D1--/" in results[0]["url"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_path_parameter_same_404_for_both_boolean_conditions_is_not_flagged():
    class CourseApiHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/courses/1/":
                self.send_response(200)
                body = b'{"id":1,"title":"course"}'
                content_type = "application/json"
            else:
                self.send_response(404)
                body = b"not found"
                content_type = "text/plain"
            self.send_header("Content-Type", content_type)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    httpd = socketserver.TCPServer(("127.0.0.1", 0), CourseApiHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        results = ken.scan_url(
            f"http://127.0.0.1:{port}/api/courses/1/",
            techniques=["boolean"],
            timeout=1,
            path_parameter="1",
        )
        assert results[0]["status"] == "not_found"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_csrf_audit_flags_post_form_with_session_cookie_and_no_token():
    class CsrfFormHandler(http.server.BaseHTTPRequestHandler):
        methods = []

        def do_GET(self):
            self.methods.append("GET")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "sessionid=test-session; Path=/; SameSite=None")
            self.end_headers()
            self.wfile.write(b'<form action="/enroll" method="post"><input name="course_id" value="5"></form>')

        def do_POST(self):
            self.methods.append("POST")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            return

    CsrfFormHandler.methods = []
    httpd = socketserver.TCPServer(("127.0.0.1", 0), CsrfFormHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        report = ken.audit_csrf(f"http://127.0.0.1:{port}/courses/5")
        assert report["status"] == "potential"
        assert any("without a hidden CSRF token" in finding for finding in report["findings"])
        assert "test-session" not in repr(report)
        assert CsrfFormHandler.methods == ["GET"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_csrf_audit_recognizes_local_storage_bearer_auth_without_cookie():
    class BearerAppHandler(http.server.BaseHTTPRequestHandler):
        methods = []

        def do_GET(self):
            self.methods.append("GET")
            self.send_response(200)
            if self.path == "/app.js":
                self.send_header("Content-Type", "application/javascript")
                body = b'const access=localStorage.getItem("access"); headers.Authorization="Bearer "+access;'
            else:
                self.send_header("Content-Type", "text/html; charset=utf-8")
                body = b'<script src="/app.js"></script><button>Enroll</button>'
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    BearerAppHandler.methods = []
    httpd = socketserver.TCPServer(("127.0.0.1", 0), BearerAppHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        report = ken.audit_csrf(f"http://127.0.0.1:{port}/courses/5")
        assert report["status"] == "review"
        assert report["bearer_auth"] is True
        assert any("Bearer token" in finding for finding in report["findings"])
        assert BearerAppHandler.methods == ["GET", "GET"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_browser_url_redacts_query_values_and_embedded_credentials():
    safe_url = ken._safe_browser_url("https://user:secret@example.test/api?token=private&course=5#fragment")
    assert "secret" not in safe_url
    assert "private" not in safe_url
    assert "user:" not in safe_url
    assert "fragment" not in safe_url
    assert "token=REDACTED" in safe_url
    assert "course=REDACTED" in safe_url


def test_browser_mode_explains_optional_playwright_dependency():
    with mock.patch.dict(sys.modules, {"playwright": None}):
        try:
            ken.run_browser("https://example.test")
        except ken.KenError as exc:
            assert "pip install playwright" in str(exc)
        else:
            raise AssertionError("browser mode should explain how to install Playwright")


def test_list_techniques_does_not_open_interactive_console():
    buffer = io.StringIO()
    with mock.patch.object(sys, "argv", ["ken.py", "--list-techniques"]):
        with contextlib.redirect_stdout(buffer):
            ken.main()
    assert "Available SQLi techniques:" in buffer.getvalue()
    assert "ken>" not in buffer.getvalue()


def test_ken_version_is_available():
    version_file = Path(ken.__file__).with_name("KEN_VERSION")
    assert ken.KEN_VERSION == version_file.read_text(encoding="utf-8").strip()


def test_update_command_dispatches_to_updater():
    with mock.patch.object(sys, "argv", ["ken.py", "update"]):
        with mock.patch.object(ken, "handle_update", return_value=0) as update:
            try:
                ken.main()
            except SystemExit as exc:
                assert exc.code == 0
            else:
                raise AssertionError("update command should exit with updater status")
    update.assert_called_once_with()


def test_running_ken_without_arguments_shows_help_not_console():
    buffer = io.StringIO()
    with mock.patch.object(sys, "argv", ["ken.py"]):
        with contextlib.redirect_stdout(buffer):
            ken.main()
    assert buffer.getvalue().startswith("usage: ken ")
    assert "ken>" not in buffer.getvalue()
    assert "--console" not in buffer.getvalue()


def test_update_refreshes_script_version_and_man_page():
    with tempfile.TemporaryDirectory() as directory:
        target_dir = Path(directory) / "checkout"
        man_dir = target_dir / "man"
        man_dir.mkdir(parents=True)
        target = target_dir / "ken.py"
        target.write_text("old script", encoding="utf-8")
        (target_dir / "KEN_VERSION").write_text("1.0.1\n", encoding="utf-8")
        (man_dir / "ken.1").write_text("old manual", encoding="utf-8")

        def fake_clone(command, **kwargs):
            clone_dir = Path(command[-1])
            (clone_dir / "ken.py").write_text("new script", encoding="utf-8")
            (clone_dir / "KEN_VERSION").write_text("1.0.2\n", encoding="utf-8")
            (clone_dir / "man").mkdir()
            (clone_dir / "man" / "ken.1").write_text("new manual", encoding="utf-8")

        with (
            mock.patch.object(ken, "KEN_VERSION", "1.0.1"),
            mock.patch.object(ken, "_fetch_remote_version", return_value="1.0.2"),
            mock.patch.object(ken.sys, "argv", [str(target)]),
            mock.patch("ken.os.access", return_value=True),
            mock.patch("ken.subprocess.run", side_effect=fake_clone),
        ):
            ken.handle_update()

        assert target.read_text(encoding="utf-8") == "new script"
        assert (target_dir / "KEN_VERSION").read_text(encoding="utf-8") == "1.0.2\n"
        assert (man_dir / "ken.1").read_text(encoding="utf-8") == "new manual"


def test_update_applies_patches_without_bumping_version():
    with tempfile.TemporaryDirectory() as directory:
        target_dir = Path(directory) / "checkout"
        man_dir = target_dir / "man"
        man_dir.mkdir(parents=True)
        target = target_dir / "ken.py"
        target.write_text("old script", encoding="utf-8")
        (target_dir / "KEN_VERSION").write_text("1.0.2\n", encoding="utf-8")
        (man_dir / "ken.1").write_text("old manual", encoding="utf-8")

        def fake_clone(command, **kwargs):
            clone_dir = Path(command[-1])
            (clone_dir / "ken.py").write_text("patched script", encoding="utf-8")
            (clone_dir / "KEN_VERSION").write_text("1.0.2\n", encoding="utf-8")
            (clone_dir / "man").mkdir()
            (clone_dir / "man" / "ken.1").write_text("patched manual", encoding="utf-8")

        with (
            mock.patch.object(ken, "KEN_VERSION", "1.0.2"),
            mock.patch.object(ken, "_fetch_remote_version", return_value="1.0.2"),
            mock.patch.object(ken.sys, "argv", [str(target)]),
            mock.patch("ken.os.access", return_value=True),
            mock.patch("ken.subprocess.run", side_effect=fake_clone),
        ):
            ken.handle_update()

        assert target.read_text(encoding="utf-8") == "patched script"
        assert (target_dir / "KEN_VERSION").read_text(encoding="utf-8") == "1.0.2\n"
        assert (man_dir / "ken.1").read_text(encoding="utf-8") == "patched manual"


def test_stacked_payloads_do_not_mutate_database():
    payloads = ken._make_payloads("http://example.test/?id=1", "stacked")
    encoded_payloads = " ".join(item["url"] for item in payloads).lower()
    assert not any(statement in encoded_payloads for statement in ("drop%20", "update%20", "create%20"))
