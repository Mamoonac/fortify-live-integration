"""Network-isolated tests for Day 08 checks and scanner integration."""

import ipaddress
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import requests

from backend.checks import check_https_availability, check_security_headers
from backend.scanner import FortifyScanner
from backend.scanner.http_client import HttpClient, HttpResponse, classify_request_exception


def make_response(
    final_url: str,
    status_code: int | None = 200,
    headers: dict[str, str] | None = None,
    error: str | None = None,
    error_type: str | None = None,
) -> HttpResponse:
    return HttpResponse(
        final_url=final_url,
        status_code=status_code,
        headers=headers or {},
        body="",
        response_time_ms=1.0,
        error=error,
        error_type=error_type,
    )


def mock_client(response: HttpResponse | object | None = None) -> Mock:
    client = Mock()
    client.verify_ssl = True
    if response is not None:
        client.get.return_value = response
    return client


class HttpsAvailabilityTests(unittest.TestCase):
    def test_https_target_reuses_the_original_response(self) -> None:
        client = mock_client()
        result = check_https_availability(
            "https://original.test/app",
            make_response("https://original.test/app"),
            client,
        )

        finding = result["findings"][0]
        self.assertEqual(finding["status"], "available")
        self.assertEqual(finding["check_name"], "https_availability")
        client.get.assert_not_called()

    def test_http_only_host_reports_connection_refused_as_unavailable(self) -> None:
        client = mock_client(
            make_response(
                "https://original.test/app?q=1",
                status_code=None,
                error="internal connection detail",
                error_type="connection_refused",
            )
        )
        result = check_https_availability(
            "http://original.test:8443/app?q=1",
            make_response("http://original.test:8443/app?q=1"),
            client,
        )

        self.assertEqual(result["findings"][0]["status"], "unavailable")
        client.get.assert_called_once_with("https://original.test:8443/app?q=1")
        self.assertNotIn("internal connection detail", json.dumps(result))

    def test_same_host_http_to_https_redirect_is_reused(self) -> None:
        client = mock_client()
        result = check_https_availability(
            "http://original.test/path?q=1",
            make_response("https://original.test/path?q=1"),
            client,
        )

        self.assertEqual(result["findings"][0]["status"], "available")
        self.assertIn("same host and port", result["findings"][0]["description"])
        client.get.assert_not_called()

    def test_https_intermediate_redirect_is_reused_after_cross_host_redirect(self) -> None:
        response = make_response("https://redirect.test/landing")
        response.redirect_history = (
            "http://original.test/path?q=1",
            "https://original.test/path?q=1",
        )
        client = mock_client()
        result = check_https_availability(
            "http://original.test/path?q=1",
            response,
            client,
        )

        self.assertEqual(result["findings"][0]["status"], "available")
        self.assertEqual(result["findings"][0]["evidence"], "https://original.test")
        client.get.assert_not_called()

    def test_redirect_to_another_host_does_not_prove_original_host_https(self) -> None:
        client = mock_client(make_response("https://original.test/path?q=1"))
        result = check_https_availability(
            "http://original.test/path?q=1",
            make_response("https://redirect.test/landing"),
            client,
        )

        self.assertEqual(result["findings"][0]["status"], "available")
        client.get.assert_called_once_with("https://original.test/path?q=1")

    def test_https_original_host_remains_assessable_after_cross_host_redirect(self) -> None:
        client = mock_client()
        result = check_https_availability(
            "https://original.test/path",
            make_response("https://redirect.test/landing"),
            client,
        )

        self.assertEqual(result["findings"][0]["status"], "available")
        client.get.assert_not_called()

    def test_tls_verification_failure_is_distinct(self) -> None:
        client = mock_client()
        result = check_https_availability(
            "https://original.test/",
            make_response(
                "https://original.test/",
                status_code=None,
                error="certificate verify failed for internal.host",
                error_type="tls_error",
            ),
            client,
        )

        finding = result["findings"][0]
        self.assertEqual(finding["status"], "request_failed")
        self.assertEqual(finding["evidence"], "tls_error")
        self.assertNotIn("internal.host", json.dumps(result))

    def test_timeout_is_reported_as_a_failed_request(self) -> None:
        result = check_https_availability(
            "https://original.test/",
            make_response(
                "https://original.test/",
                status_code=None,
                error="internal timeout detail",
                error_type="timeout",
            ),
            mock_client(),
        )

        self.assertEqual(result["findings"][0]["status"], "request_failed")
        self.assertEqual(result["findings"][0]["evidence"], "timeout")

    def test_failed_https_upgrade_from_a_redirect_is_not_retried(self) -> None:
        client = mock_client()
        response = make_response(
            "https://original.test/",
            status_code=None,
            error="private certificate detail",
            error_type="tls_error",
        )
        response.request_history = (
            "http://original.test/",
            "https://original.test/",
        )
        result = check_https_availability(
            "http://original.test/",
            response,
            client,
        )

        self.assertEqual(result["findings"][0]["status"], "request_failed")
        self.assertEqual(result["findings"][0]["evidence"], "tls_error")
        client.get.assert_not_called()

    def test_dns_and_validation_errors_are_not_assessed(self) -> None:
        for error_type in ("dns_error", "validation_error"):
            with self.subTest(error_type=error_type):
                client = mock_client()
                result = check_https_availability(
                    "http://original.test/",
                    make_response(
                        "http://original.test/",
                        status_code=None,
                        error="sensitive resolver detail",
                        error_type=error_type,
                    ),
                    client,
                )

                self.assertEqual(result["findings"][0]["status"], "not_assessed")
                client.get.assert_not_called()

    def test_invalid_response_and_disabled_verification_are_not_assessed(self) -> None:
        invalid_result = check_https_availability(
            "https://original.test/",
            object(),
            mock_client(),
        )
        self.assertEqual(invalid_result["findings"][0]["status"], "not_assessed")

        insecure_client = mock_client()
        insecure_client.verify_ssl = False
        insecure_result = check_https_availability(
            "http://original.test/",
            make_response("http://original.test/"),
            insecure_client,
        )
        self.assertEqual(insecure_result["findings"][0]["status"], "not_assessed")
        insecure_client.get.assert_not_called()

    def test_rejected_redirect_after_https_response_still_proves_original_https(self) -> None:
        result = check_https_availability(
            "https://original.test/",
            make_response(
                "https://original.test/",
                status_code=302,
                headers={"Location": "http://127.0.0.1/"},
                error="Rejected redirect destination: private address",
                error_type="redirect_error",
            ),
            mock_client(),
        )

        self.assertEqual(result["findings"][0]["status"], "available")
        self.assertIn("redirect could not be followed", result["findings"][0]["description"])

    def test_probe_request_exceptions_are_classified(self) -> None:
        client = mock_client()
        client.get.side_effect = requests.exceptions.SSLError("private certificate detail")
        result = check_https_availability(
            "http://original.test/",
            make_response("http://original.test/"),
            client,
        )

        self.assertEqual(result["findings"][0]["status"], "request_failed")
        self.assertEqual(result["findings"][0]["evidence"], "tls_error")
        self.assertNotIn("private certificate detail", json.dumps(result))


class SecurityHeaderTests(unittest.TestCase):
    def test_all_six_valid_header_values_are_reported(self) -> None:
        headers = {
            "Strict-Transport-Security": (
                "max-age=31536000; includeSubDomains; preload"
            ),
            "Content-Security-Policy": (
                "default-src 'self'; object-src 'none'; base-uri 'self'"
            ),
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "SAMEORIGIN",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(self)",
        }
        result = check_security_headers(make_response("https://original.test/", headers=headers))

        self.assertEqual(result["status"], "completed")
        self.assertEqual(len(result["findings"]), 6)
        self.assertTrue(all(item["status"] == "valid" for item in result["findings"]))
        self.assertTrue(all(item["check_name"] == "security_headers" for item in result["findings"]))
        required_fields = {
            "check_name",
            "name",
            "status",
            "severity",
            "evidence",
            "description",
            "recommendation",
        }
        self.assertTrue(
            all(required_fields.issubset(item) for item in result["findings"])
        )
        self.assertEqual(result["findings"][0]["evidence"], headers["Strict-Transport-Security"])

    def test_all_six_missing_headers_have_header_specific_severities(self) -> None:
        result = check_security_headers(make_response("https://original.test/"))
        findings = {item["name"]: item for item in result["findings"]}

        self.assertEqual(len(findings), 6)
        self.assertTrue(all(item["status"] == "missing" for item in findings.values()))
        self.assertEqual(findings["Strict-Transport-Security"]["severity"], "high")
        self.assertEqual(findings["Content-Security-Policy"]["severity"], "high")
        self.assertEqual(findings["Permissions-Policy"]["severity"], "low")

    def test_weak_hsts_and_csp_are_not_called_valid(self) -> None:
        result = check_security_headers(
            make_response(
                "https://original.test/",
                headers={
                    "Strict-Transport-Security": "max-age=0",
                    "Content-Security-Policy": "script-src * 'unsafe-inline'",
                },
            )
        )
        findings = {item["name"]: item for item in result["findings"]}

        self.assertEqual(findings["Strict-Transport-Security"]["status"], "weak")
        self.assertIn("disables HSTS", findings["Strict-Transport-Security"]["description"])
        self.assertEqual(findings["Content-Security-Policy"]["status"], "weak")
        self.assertIn("not a full CSP security audit", findings["Content-Security-Policy"]["description"])

    def test_invalid_values_are_detected_for_each_relevant_header(self) -> None:
        result = check_security_headers(
            make_response(
                "https://original.test/",
                headers={
                    "Strict-Transport-Security": "max-age=not-a-number",
                    "Content-Security-Policy": "",
                    "X-Content-Type-Options": "sniff",
                    "X-Frame-Options": "ALLOW-FROM https://frame.test",
                    "Referrer-Policy": "unknown-policy",
                    "Permissions-Policy": "camera=",
                },
            )
        )
        findings = {item["name"]: item for item in result["findings"]}

        for name in (
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Referrer-Policy",
            "Permissions-Policy",
        ):
            self.assertEqual(findings[name]["status"], "invalid", name)

    def test_preload_without_subdomains_is_weak(self) -> None:
        result = check_security_headers(
            make_response(
                "https://original.test/",
                headers={"Strict-Transport-Security": "max-age=31536000; preload"},
            )
        )

        self.assertEqual(result["findings"][0]["status"], "weak")
        self.assertIn("preload conditions", result["findings"][0]["description"])

    def test_large_numeric_hsts_age_is_handled_without_integer_overflow(self) -> None:
        result = check_security_headers(
            make_response(
                "https://original.test/",
                headers={"Strict-Transport-Security": f"max-age={'9' * 5000}"},
            )
        )

        self.assertEqual(result["findings"][0]["status"], "valid")
        json.dumps(result, allow_nan=False)

    def test_http_response_does_not_assess_hsts(self) -> None:
        result = check_security_headers(
            make_response(
                "http://original.test/",
                headers={"Strict-Transport-Security": "max-age=31536000"},
            )
        )

        self.assertEqual(result["findings"][0]["status"], "not_assessed")
        self.assertIsNone(result["findings"][0]["evidence"])
        self.assertTrue(all(item["status"] != "missing" for item in result["findings"][:1]))

    def test_failed_or_invalid_response_marks_headers_not_assessed(self) -> None:
        for response in (
            make_response(
                "https://original.test/",
                status_code=None,
                error="private connection detail",
                error_type="connection_error",
            ),
            object(),
        ):
            with self.subTest(response=response):
                result = check_security_headers(response)
                self.assertEqual(result["status"], "not_assessed")
                self.assertEqual(len(result["findings"]), 6)
                self.assertTrue(
                    all(item["status"] == "not_assessed" for item in result["findings"])
                )


class HttpClientRegressionTests(unittest.TestCase):
    def test_request_keeps_tls_verification_enabled(self) -> None:
        client = HttpClient()
        target_url = "https://original.test/path"
        client.session.get = Mock(
            return_value=SimpleNamespace(
                url=target_url,
                status_code=200,
                headers={},
                text="",
            )
        )
        with patch(
            "backend.scanner.http_client.validate_and_resolve_url",
            return_value=(
                target_url,
                (ipaddress.ip_address("93.184.216.34"),),
            ),
        ):
            response = client.get(target_url)

        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.error)
        self.assertIs(client.session.get.call_args.kwargs["verify"], True)
        client.close()

    def test_rejected_redirect_is_not_followed(self) -> None:
        client = HttpClient()
        target_url = "https://original.test/"
        client._request_once = Mock(
            return_value=make_response(
                target_url,
                status_code=302,
                headers={"Location": "http://127.0.0.1/"},
            )
        )
        with patch(
            "backend.scanner.http_client.validate_and_resolve_url",
            side_effect=[
                (target_url, (ipaddress.ip_address("93.184.216.34"),)),
                ValueError("private destination"),
            ],
        ):
            response = client.get(target_url)

        self.assertEqual(response.error_type, "redirect_error")
        self.assertEqual(client._request_once.call_count, 1)
        self.assertEqual(response.request_history, (target_url,))
        client.close()

    def test_network_exceptions_have_stable_categories(self) -> None:
        self.assertEqual(
            classify_request_exception(requests.exceptions.SSLError("certificate")),
            "tls_error",
        )
        self.assertEqual(
            classify_request_exception(requests.exceptions.ConnectTimeout("timeout")),
            "timeout",
        )
        # 10061 is WSAECONNREFUSED on Windows; on Linux
        # errno.ECONNREFUSED is 111, so an errno-only check missed it.
        refused = requests.exceptions.ConnectionError("refused")
        refused.__cause__ = ConnectionRefusedError(10061, "refused")
        self.assertEqual(classify_request_exception(refused), "connection_refused")


class ScannerIntegrationTests(unittest.TestCase):
    @patch("backend.scanner.validate_and_normalize_url", return_value="https://original.test/")
    def test_scan_results_are_json_serializable_and_do_not_leak_unrelated_headers(
        self, _validate: Mock
    ) -> None:
        client = mock_client(
            make_response(
                "https://original.test/",
                headers={
                    "Content-Security-Policy": "default-src 'self'",
                    "Set-Cookie": "session=private-value",
                },
            )
        )
        scanner = FortifyScanner(
            "https://original.test/",
            http_client=client,
            authorization_confirmed=True,
        )

        result = scanner.scan()
        serialized = json.dumps(result.to_dict())

        self.assertEqual(client.get.call_count, 1)
        self.assertEqual(len(result.checks), 2)
        self.assertIn('"check_name": "security_headers"', serialized)
        self.assertNotIn("session=private-value", serialized)

    @patch("backend.scanner.validate_and_normalize_url", side_effect=ValueError("Unable to resolve hostname"))
    def test_dns_failure_is_structured_without_a_request(self, _validate: Mock) -> None:
        client = mock_client()
        scanner = FortifyScanner(
            "https://original.test/",
            http_client=client,
            authorization_confirmed=True,
        )

        result = scanner.scan()

        self.assertEqual(result.error_type, "dns_error")
        self.assertTrue(all(item["status"] == "not_assessed" for item in result.checks))
        self.assertNotIn("Unable to resolve hostname", json.dumps(result.to_dict()))
        client.get.assert_not_called()

    def test_private_target_is_rejected_without_network_access(self) -> None:
        client = mock_client()
        scanner = FortifyScanner(
            "http://127.0.0.1/",
            http_client=client,
            authorization_confirmed=True,
        )

        result = scanner.scan()

        self.assertEqual(result.error_type, "validation_error")
        self.assertIsNone(result.normalized_url)
        client.get.assert_not_called()

    def test_authorization_is_required_before_network_access(self) -> None:
        client = mock_client()
        scanner = FortifyScanner("https://original.test/", http_client=client)

        result = scanner.scan()

        self.assertEqual(result.error_type, "authorization_required")
        self.assertTrue(all(item["status"] == "not_assessed" for item in result.checks))
        json.dumps(result.to_dict())
        client.get.assert_not_called()

    def test_scanner_refuses_a_client_with_tls_verification_disabled(self) -> None:
        client = mock_client()
        client.verify_ssl = False
        scanner = FortifyScanner(
            "https://original.test/",
            http_client=client,
            authorization_confirmed=True,
        )

        result = scanner.scan()

        self.assertEqual(result.error_type, "tls_verification_disabled")
        self.assertEqual(result.checks[0]["findings"][0]["status"], "not_assessed")
        client.get.assert_not_called()

    @patch("backend.scanner.validate_and_normalize_url", return_value="https://original.test/")
    def test_invalid_http_client_response_is_reported_not_raised(
        self, _validate: Mock
    ) -> None:
        client = mock_client(object())
        scanner = FortifyScanner(
            "https://original.test/",
            http_client=client,
            authorization_confirmed=True,
        )

        result = scanner.scan()

        self.assertEqual(result.response.error_type, "invalid_response")
        self.assertEqual(result.checks[0]["findings"][0]["status"], "not_assessed")
        json.dumps(result.to_dict())

    @patch("backend.scanner.validate_and_normalize_url", return_value="https://original.test/")
    def test_request_exception_is_returned_as_a_structured_failure(
        self, _validate: Mock
    ) -> None:
        client = mock_client()
        client.get.side_effect = requests.exceptions.ConnectTimeout("private timeout")
        scanner = FortifyScanner(
            "https://original.test/",
            http_client=client,
            authorization_confirmed=True,
        )

        result = scanner.scan()

        self.assertEqual(result.error_type, "timeout")
        self.assertEqual(result.checks[0]["findings"][0]["status"], "request_failed")
        self.assertNotIn("private timeout", json.dumps(result.to_dict()))


if __name__ == "__main__":
    unittest.main()
