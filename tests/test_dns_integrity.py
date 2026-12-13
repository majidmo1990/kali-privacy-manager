from kpm.modules.dns_integrity import (
    _classify_resolver,
    _classify_encrypted_transport,
    _error_detail,
    _is_suspicious_answer,
)


def test_private_probe_answer_is_flagged():
    assert _is_suspicious_answer("10.10.34.35")


def test_public_answer_is_not_flagged():
    assert not _is_suspicious_answer("1.1.1.1")


def test_resolver_classifies_suspected_rewrite():
    item = {
        "unexpected_private_answers": [{"name": "dns.google"}],
        "udp": [{"status": "success"}],
        "dot": {"status": "failed"},
        "doh": {"status": "failed"},
    }
    assert _classify_resolver(item) == "suspected_rewrite"


def test_resolver_classifies_encrypted_transport_unverified():
    item = {
        "unexpected_private_answers": [],
        "udp": [{"status": "success"}],
        "dot": {"status": "failed"},
        "doh": {"status": "failed"},
    }
    assert _classify_resolver(item) == "normal_response_observed"


def test_resolver_classifies_normal_when_encrypted_transport_verified():
    item = {
        "unexpected_private_answers": [],
        "udp": [{"status": "success"}],
        "dot": {"status": "verified"},
        "doh": {"status": "failed"},
    }
    assert _classify_resolver(item) == "normal_response_observed"


def test_resolver_classifies_inconclusive_without_udp_success():
    item = {
        "unexpected_private_answers": [],
        "udp": [{"status": "failed"}],
        "dot": {"status": "failed"},
        "doh": {"status": "failed"},
    }
    assert _classify_resolver(item) == "inconclusive"


def test_error_detail_is_single_line_and_bounded():
    detail = _error_detail(RuntimeError("first line\nsecond line"))
    assert detail == "first line second line"
    assert len(_error_detail(RuntimeError("x" * 500))) == 240



def test_encrypted_transport_reports_neither_verified():
    item = {
        "dot": {"status": "failed"},
        "doh": {"status": "failed"},
    }
    assert _classify_encrypted_transport(item) == "neither_verified"


def test_encrypted_transport_reports_dot_only():
    item = {
        "dot": {"status": "verified"},
        "doh": {"status": "failed"},
    }
    assert _classify_encrypted_transport(item) == "dot_verified"


def test_encrypted_transport_reports_doh_only():
    item = {
        "dot": {"status": "failed"},
        "doh": {"status": "verified"},
    }
    assert _classify_encrypted_transport(item) == "doh_verified"


def test_encrypted_transport_reports_both():
    item = {
        "dot": {"status": "verified"},
        "doh": {"status": "verified"},
    }
    assert _classify_encrypted_transport(item) == "dot_and_doh_verified"
