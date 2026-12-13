"""Active DNS integrity checks. No system configuration is modified."""

import base64
from datetime import datetime
import http.client
import ipaddress
import secrets
import socket
import ssl
import struct
import time
from urllib.parse import quote


RESOLVERS = (
    {
        "name": "cloudflare",
        "ip": "1.1.1.1",
        "hostname": "one.one.one.one",
        "doh_host": "cloudflare-dns.com",
        "doh_path": "/dns-query",
    },
    {
        "name": "google",
        "ip": "8.8.8.8",
        "hostname": "dns.google",
        "doh_host": "dns.google",
        "doh_path": "/resolve",
    },
    {
        "name": "quad9",
        "ip": "9.9.9.9",
        "hostname": "dns.quad9.net",
        "doh_host": "dns.quad9.net",
        "doh_path": "/dns-query",
    },
)

PROBES = (
    "cloudflare-dns.com",
    "dns.google",
    "dns.quad9.net",
    "example.com",
)

TIMEOUT = 4.0
MAX_DNS_MESSAGE = 4096


def _build_query(name, qtype=1):
    if not isinstance(name, str) or not name or len(name) > 253:
        raise ValueError("Invalid DNS query name.")

    labels = name.rstrip(".").split(".")
    encoded = bytearray()

    for label in labels:
        raw = label.encode("idna")
        if not raw or len(raw) > 63:
            raise ValueError("Invalid DNS label.")
        encoded.append(len(raw))
        encoded.extend(raw)

    encoded.append(0)
    transaction_id = secrets.randbelow(65536)
    header = struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)
    question = bytes(encoded) + struct.pack("!HH", qtype, 1)
    return transaction_id, header + question


def _skip_name(packet, offset):
    while True:
        if offset >= len(packet):
            raise ValueError("Truncated DNS name.")

        length = packet[offset]

        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Truncated DNS compression pointer.")
            return offset + 2

        if length & 0xC0:
            raise ValueError("Invalid DNS label encoding.")

        offset += 1
        if length == 0:
            return offset

        if length > 63 or offset + length > len(packet):
            raise ValueError("Invalid DNS label length.")

        offset += length


def _parse_response(packet, expected_id):
    if len(packet) < 12 or len(packet) > MAX_DNS_MESSAGE:
        raise ValueError("Invalid DNS response size.")

    transaction_id, flags, questions, answers, _, _ = struct.unpack(
        "!HHHHHH", packet[:12]
    )

    if transaction_id != expected_id:
        raise ValueError("DNS transaction ID mismatch.")
    if not flags & 0x8000:
        raise ValueError("DNS response flag is missing.")
    if flags & 0x0200:
        raise ValueError("Truncated DNS response.")
    if flags & 0x000F:
        raise ValueError(f"DNS response error code: {flags & 0x000F}.")
    if questions != 1 or answers > 128:
        raise ValueError("Unexpected DNS response counts.")

    offset = 12
    offset = _skip_name(packet, offset) + 4
    if offset > len(packet):
        raise ValueError("Truncated DNS question.")

    records = []

    for _ in range(answers):
        offset = _skip_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("Truncated DNS answer.")

        rtype, rclass, ttl, rdlength = struct.unpack(
            "!HHIH", packet[offset:offset + 10]
        )
        offset += 10

        if offset + rdlength > len(packet):
            raise ValueError("Truncated DNS record.")

        raw = packet[offset:offset + rdlength]
        offset += rdlength

        if rclass == 1 and rtype == 1 and rdlength == 4:
            records.append(str(ipaddress.ip_address(raw)))
        elif rclass == 1 and rtype == 28 and rdlength == 16:
            records.append(str(ipaddress.ip_address(raw)))

    return {
        "rcode": flags & 0x000F,
        "answers": records,
        "answer_count": answers,
    }


def _recv_exact(sock, size):
    chunks = bytearray()
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            raise OSError("Connection closed during DNS response.")
        chunks.extend(part)
    return bytes(chunks)


def _exchange_udp(server_ip, name):
    transaction_id, query = _build_query(name)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.sendto(query, (server_ip, 53))
        packet, _ = sock.recvfrom(MAX_DNS_MESSAGE)
    return _parse_response(packet, transaction_id)


def _exchange_tls(server_ip, server_name, name):
    transaction_id, query = _build_query(name)
    context = ssl.create_default_context()

    with socket.create_connection((server_ip, 853), timeout=TIMEOUT) as raw:
        with context.wrap_socket(raw, server_hostname=server_name) as tls:
            tls.settimeout(TIMEOUT)
            tls.sendall(struct.pack("!H", len(query)) + query)
            length = struct.unpack("!H", _recv_exact(tls, 2))[0]

            if length < 12 or length > MAX_DNS_MESSAGE:
                raise ValueError("Invalid DNS-over-TLS message length.")

            packet = _recv_exact(tls, length)
            result = _parse_response(packet, transaction_id)
            return result, {
                "tls_version": tls.version(),
                "cipher": tls.cipher()[0] if tls.cipher() else None,
                "certificate_verified": True,
                "server_hostname": server_name,
            }


def _exchange_doh(server_ip, host, path, name):
    transaction_id, query = _build_query(name)
    encoded = base64.urlsafe_b64encode(query).rstrip(b"=").decode("ascii")

    if host == "dns.google":
        request_path = f"{path}?name={quote(name)}&type=A"
        request_headers = {"Accept": "application/dns-json"}
    else:
        request_path = f"{path}?dns={encoded}"
        request_headers = {"Accept": "application/dns-message"}

    context = ssl.create_default_context()

    with socket.create_connection((server_ip, 443), timeout=TIMEOUT) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            tls.settimeout(TIMEOUT)
            connection = http.client.HTTPConnection(host, 443, timeout=TIMEOUT)
            connection.sock = tls
            try:
                request_headers["Host"] = host
                connection.request("GET", request_path, headers=request_headers)
                response = connection.getresponse()
                body = response.read(MAX_DNS_MESSAGE + 1)

                if response.status != 200:
                    raise OSError(f"DoH HTTP status: {response.status}.")
                if len(body) > MAX_DNS_MESSAGE:
                    raise ValueError("DoH response is too large.")

                if host == "dns.google":
                    import json
                    data = json.loads(body.decode("utf-8"))
                    if data.get("Status") != 0:
                        raise ValueError("Google DoH returned a DNS error.")
                    records = []
                    for item in data.get("Answer", []):
                        if item.get("type") == 1:
                            try:
                                records.append(str(ipaddress.ip_address(item["data"])))
                            except (ValueError, KeyError, TypeError):
                                continue
                    result = {"rcode": 0, "answers": records,
                              "answer_count": len(data.get("Answer", []))}
                else:
                    result = _parse_response(body, transaction_id)

                return result, {
                    "tls_version": tls.version(),
                    "cipher": tls.cipher()[0] if tls.cipher() else None,
                    "certificate_verified": True,
                    "server_hostname": host,
                }
            finally:
                connection.close()


def _is_suspicious_answer(address):
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return True

    return not parsed.is_global


def _error_detail(exc):
    """Return bounded, single-line diagnostic text."""
    detail = " ".join(str(exc).split())
    return detail[:240] or type(exc).__name__


def _classify_resolver(item):
    """Classify DNS answers independently from transport security."""
    if item.get("unexpected_private_answers"):
        return "suspected_rewrite"

    udp_ok = any(
        probe.get("status") == "success"
        for probe in item.get("udp", [])
    )
    return "normal_response_observed" if udp_ok else "inconclusive"


def _classify_encrypted_transport(item):
    """Report DoT and DoH verification independently."""
    dot_ok = item.get("dot", {}).get("status") == "verified"
    doh_ok = item.get("doh", {}).get("status") == "verified"

    if dot_ok and doh_ok:
        return "dot_and_doh_verified"
    if dot_ok:
        return "dot_verified"
    if doh_ok:
        return "doh_verified"
    return "neither_verified"


def run_integrity_check(probes=None):
    """Run explicit active checks against fixed public resolver endpoints."""
    probes = tuple(probes or PROBES)
    if not probes or len(probes) > 12:
        raise ValueError("Provide between 1 and 12 DNS probe names.")

    results = {
        "status": "completed",
        "mode": "active_read_only",
        "generated_at": datetime.now().astimezone().isoformat(),
        "configuration_changed": False,
        "resolver_results": [],
        "summary": {
            "unexpected_private_answers": [],
            "verified_dot": 0,
            "verified_doh": 0,
            "dns_response_classifications": {
                "normal_response_observed": 0,
                "suspected_rewrite": 0,
                "inconclusive": 0,
            },
            "encrypted_transport_classifications": {
                "dot_and_doh_verified": 0,
                "dot_verified": 0,
                "doh_verified": 0,
                "neither_verified": 0,
            },
        },
        "limitations": [
            "A DNS answer does not prove which physical resolver produced it.",
            "A failed encrypted connection does not prove interception.",
            "Private answers may be intentional on managed or captive networks.",
        ],
    }

    for resolver in RESOLVERS:
        item = {
            "resolver": resolver["name"],
            "endpoint": resolver["ip"],
            "classification": "inconclusive",
            "unexpected_private_answers": [],
            "udp": [],
            "dot": {"status": "not_tested"},
            "doh": {"status": "not_tested"},
        }

        for name in probes:
            probe = {"name": name}
            started = time.monotonic()
            try:
                answer = _exchange_udp(resolver["ip"], name)
                probe.update(answer)
                probe["status"] = "success"
                probe["duration_ms"] = round((time.monotonic() - started) * 1000, 1)

                suspicious = [
                    value for value in answer["answers"]
                    if _is_suspicious_answer(value)
                ]
                if suspicious:
                    item["unexpected_private_answers"].append({
                        "name": name,
                        "addresses": suspicious,
                    })
                    results["summary"]["unexpected_private_answers"].append({
                        "resolver": resolver["name"],
                        "name": name,
                        "addresses": suspicious,
                    })
            except (OSError, ValueError, ssl.SSLError, socket.timeout) as exc:
                probe.update({
                    "status": "failed",
                    "error": type(exc).__name__,
                    "error_detail": _error_detail(exc),
                })
            item["udp"].append(probe)

        dot_started = time.monotonic()
        try:
            answer, security = _exchange_tls(
                resolver["ip"], resolver["hostname"], probes[0]
            )
            item["dot"] = {
                "status": "verified",
                "answer": answer,
                "security": security,
                "duration_ms": round((time.monotonic() - dot_started) * 1000, 1),
            }
            results["summary"]["verified_dot"] += 1
        except (OSError, ValueError, ssl.SSLError, socket.timeout) as exc:
            item["dot"] = {
                "status": "failed",
                "error": type(exc).__name__,
                "error_detail": _error_detail(exc),
            }

        doh_started = time.monotonic()
        try:
            answer, security = _exchange_doh(
                resolver["ip"], resolver["doh_host"],
                resolver["doh_path"], probes[0]
            )
            item["doh"] = {
                "status": "verified",
                "answer": answer,
                "security": security,
                "duration_ms": round((time.monotonic() - doh_started) * 1000, 1),
            }
            results["summary"]["verified_doh"] += 1
        except (OSError, ValueError, ssl.SSLError, socket.timeout) as exc:
            item["doh"] = {
                "status": "failed",
                "error": type(exc).__name__,
                "error_detail": _error_detail(exc),
            }

        item["dns_response_classification"] = _classify_resolver(item)
        item["encrypted_transport_classification"] = (
            _classify_encrypted_transport(item)
        )
        results["summary"]["dns_response_classifications"][
            item["dns_response_classification"]
        ] += 1
        results["summary"]["encrypted_transport_classifications"][
            item["encrypted_transport_classification"]
        ] += 1
        results["resolver_results"].append(item)

    if results["summary"]["unexpected_private_answers"]:
        results["status"] = "anomaly_observed"

    return results
