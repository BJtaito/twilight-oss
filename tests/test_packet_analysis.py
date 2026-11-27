import socket
import struct
import tempfile
import unittest
import hashlib
from pathlib import Path

from twilight.packet_analysis import (
    PacketAnalysisError,
    _capture_packets,
    _reassemble_stream,
    _tls_certificates,
    _tls_client_hello,
    analyze_packet_capture,
)
from twilight.triage import analyze_file


def ethernet_ipv4(payload: bytes, *, protocol: int, source: str, destination: str) -> bytes:
    ethernet = b"\x00" * 12 + struct.pack("!H", 0x0800)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, protocol, 0,
        socket.inet_aton(source), socket.inet_aton(destination),
    )
    return ethernet + ip + payload


def ethernet_ipv4_fragment(
    payload: bytes, *, protocol: int, source: str, destination: str,
    identification: int, offset: int, more: bool,
) -> bytes:
    ethernet = b"\x00" * 12 + struct.pack("!H", 0x0800)
    flags_offset = (0x2000 if more else 0) | (offset // 8)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), identification, flags_offset,
        64, protocol, 0, socket.inet_aton(source), socket.inet_aton(destination),
    )
    return ethernet + ip + payload


def udp_packet(source_port: int, destination_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload


def tcp_packet(source_port: int, destination_port: int, payload: bytes, sequence: int = 1) -> bytes:
    return struct.pack("!HHIIHHHH", source_port, destination_port, sequence, 0, 0x5000, 8192, 0, 0) + payload


def ethernet_ipv6(payload: bytes, *, protocol: int, source: str, destination: str) -> bytes:
    ethernet = b"\x00" * 12 + struct.pack("!H", 0x86DD)
    header = struct.pack(
        "!IHBB16s16s", 0x60000000, len(payload), protocol, 64,
        socket.inet_pton(socket.AF_INET6, source), socket.inet_pton(socket.AF_INET6, destination),
    )
    return ethernet + header + payload


def tls_client_hello(server_name: str) -> bytes:
    encoded = server_name.encode("ascii")
    name_list = struct.pack("!H", len(encoded) + 3) + b"\0" + struct.pack("!H", len(encoded)) + encoded
    extension = struct.pack("!HH", 0, len(name_list)) + name_list
    body = b"\x03\x03" + b"\0" * 32 + b"\0" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\0" + struct.pack("!H", len(extension)) + extension
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def tls_client_hello_ja4(server_name: str) -> bytes:
    encoded = server_name.encode("ascii")
    names = struct.pack("!H", len(encoded) + 3) + b"\0" + struct.pack("!H", len(encoded)) + encoded
    extensions = b"".join((
        struct.pack("!HH", 0, len(names)) + names,
        struct.pack("!HH", 43, 5) + b"\x04\x03\x04\x03\x03",
        struct.pack("!HH", 16, 5) + b"\x00\x03\x02h2",
        struct.pack("!HH", 13, 6) + b"\x00\x04\x04\x03\x08\x04",
    ))
    body = (b"\x03\x03" + b"\0" * 32 + b"\0" + struct.pack("!H", 4)
            + b"\x13\x02\x13\x01" + b"\x01\0" + struct.pack("!H", len(extensions)) + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def tls_server_flight(certificate: bytes) -> bytes:
    supported_version = struct.pack("!HHH", 43, 2, 0x0304)
    server_body = (
        b"\x03\x03" + b"\x11" * 32 + b"\0" + b"\x13\x01" + b"\0"
        + struct.pack("!H", len(supported_version)) + supported_version
    )
    server_hello = b"\x02" + len(server_body).to_bytes(3, "big") + server_body
    certificate_list = len(certificate).to_bytes(3, "big") + certificate
    certificate_body = len(certificate_list).to_bytes(3, "big") + certificate_list
    certificate_message = b"\x0b" + len(certificate_body).to_bytes(3, "big") + certificate_body
    handshakes = server_hello + certificate_message
    return b"\x16\x03\x03" + struct.pack("!H", len(handshakes)) + handshakes


def dns_query(name: str) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)


def pcap_bytes(packets: list[bytes]) -> bytes:
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for packet in packets:
        data += struct.pack("<IIII", 0, 0, len(packet), len(packet)) + packet
    return bytes(data)


def timed_pcap_bytes(packets: list[tuple[int, int, bytes]]) -> bytes:
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for seconds, microseconds, packet in packets:
        data += struct.pack("<IIII", seconds, microseconds, len(packet), len(packet)) + packet
    return bytes(data)


def pcapng_bytes(packet: bytes) -> bytes:
    return pcapng_section(packet, link_type=1)


def pcapng_section(packet: bytes, *, link_type: int) -> bytes:
    shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    idb = struct.pack("<IIHHII", 1, 20, link_type, 0, 65535, 20)
    padded = packet + b"\0" * ((-len(packet)) % 4)
    length = 32 + len(padded)
    epb = struct.pack("<IIIIIII", 6, length, 0, 0, 0, len(packet), len(packet)) + padded + struct.pack("<I", length)
    return shb + idb + epb


class PacketAnalysisTests(unittest.TestCase):
    def test_network_timeline_preserves_capture_time_and_orders_events(self):
        http = ethernet_ipv4(
            tcp_packet(50000, 80, b"GET /later HTTP/1.1\r\nHost: timeline.test\r\n\r\n"),
            protocol=6, source="192.0.2.10", destination="198.51.100.20",
        )
        dns = ethernet_ipv4(
            udp_packet(53000, 53, dns_query("timeline.test")),
            protocol=17, source="192.0.2.10", destination="198.51.100.53",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "timeline.pcap"
            path.write_bytes(timed_pcap_bytes([(10, 250000, dns), (11, 500000, http)]))
            result = analyze_packet_capture(path)
        self.assertEqual([item.category for item in result.network_timeline], ["dns_query", "http_request"])
        self.assertEqual(result.network_timeline[0].timestamp_ns, 10_250_000_000)
        self.assertEqual(result.network_timeline[0].relative_ms, 0.0)
        self.assertEqual(result.network_timeline[1].relative_ms, 1250.0)
        self.assertEqual(result.network_timeline[1].packet_index, 2)
        self.assertEqual(result.to_dict()["network_timeline"][0]["summary"], "timeline.test")

    def test_pcap_extracts_flows_dns_and_http(self):
        dns = ethernet_ipv4(
            udp_packet(53000, 53, dns_query("example.test")),
            protocol=17, source="192.0.2.10", destination="198.51.100.53",
        )
        http = ethernet_ipv4(
            tcp_packet(50000, 80, b"GET /index HTTP/1.1\r\nHost: example.test\r\n\r\n"),
            protocol=6, source="192.0.2.10", destination="198.51.100.20",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.pcap"
            path.write_bytes(pcap_bytes([dns, http]))
            result = analyze_packet_capture(path)
        self.assertEqual(result.packet_count, 2)
        self.assertEqual(result.protocol_counts, {"udp": 1, "tcp": 1})
        self.assertEqual(result.dns_queries[0].name, "example.test")
        self.assertEqual(result.http_observations[0].host, "example.test")
        self.assertEqual(len(result.flows), 2)

    def test_pcapng_enhanced_packet_is_supported(self):
        packet = ethernet_ipv4(
            udp_packet(1, 2, b"data"), protocol=17,
            source="203.0.113.1", destination="203.0.113.2",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.pcapng"
            path.write_bytes(pcapng_bytes(packet))
            result = analyze_packet_capture(path)
        self.assertEqual(result.format, "pcapng")
        self.assertEqual(result.packet_count, 1)
        self.assertEqual(result.flows[0].destination_port, 2)

    def test_pcapng_sections_reset_interface_ids(self):
        ignored = b"\x45" + b"\0" * 39
        ethernet = ethernet_ipv4(
            udp_packet(1000, 2000, b"section"),
            protocol=17,
            source="203.0.113.1",
            destination="203.0.113.2",
        )
        payload = (
            pcapng_section(ignored, link_type=101)
            + pcapng_section(ethernet, link_type=1)
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "multi-section.pcapng"
            path.write_bytes(payload)
            result = analyze_packet_capture(path)

        self.assertEqual(result.link_types, (1, 101))
        self.assertEqual(result.protocol_counts, {"other": 1, "udp": 1})
        self.assertEqual(result.flows[0].destination_port, 2000)

    def test_capture_packet_materialization_stops_at_sentinel_bound(self):
        packet = ethernet_ipv4(
            udp_packet(1, 2, b"bounded"),
            protocol=17,
            source="192.0.2.1",
            destination="192.0.2.2",
        )
        payload = pcap_bytes([packet, packet, packet, packet])

        _format, packets, _links = _capture_packets(payload, packet_limit=2)

        self.assertEqual(len(tuple(packets)), 2)
        pcapng = pcapng_section(packet, link_type=1) * 4
        capture_format, packets, _links = _capture_packets(
            pcapng,
            packet_limit=2,
        )
        self.assertEqual(capture_format, "pcapng")
        self.assertEqual(len(tuple(packets)), 2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bounded.pcap"
            path.write_bytes(payload)
            result = analyze_packet_capture(path, max_packets=1)
        self.assertEqual(result.packet_count, 1)
        self.assertTrue(result.truncated)

    def test_reassembles_split_http_and_tls_sni(self):
        http = b"GET /split HTTP/1.1\r\nHost: split.example\r\n\r\n"
        hello = tls_client_hello("tls.example")
        packets = [
            ethernet_ipv4(tcp_packet(50000, 80, http[:12], 100), protocol=6, source="192.0.2.1", destination="192.0.2.2"),
            ethernet_ipv4(tcp_packet(50000, 80, http[12:], 112), protocol=6, source="192.0.2.1", destination="192.0.2.2"),
            ethernet_ipv4(tcp_packet(50001, 443, hello[:20], 200), protocol=6, source="192.0.2.1", destination="192.0.2.3"),
            ethernet_ipv4(tcp_packet(50001, 443, hello[20:], 220), protocol=6, source="192.0.2.1", destination="192.0.2.3"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "streams.pcap"
            path.write_bytes(pcap_bytes(packets))
            result = analyze_packet_capture(path)
        self.assertEqual(result.http_observations[0].host, "split.example")
        self.assertEqual(result.tls_observations[0].server_name, "tls.example")
        self.assertEqual(result.tls_observations[0].legacy_version, "0x0303")
        self.assertEqual(result.tls_observations[0].cipher_suites, ("0x1301",))
        self.assertEqual(result.tls_observations[0].extension_types, (0,))
        self.assertEqual(len(result.tls_observations[0].ja3_hash), 32)
        self.assertEqual(result.review_queue[0].category, "cleartext_http")
        self.assertEqual(result.review_queue[1].category, "tls_client_hello")

    def test_tcp_reassembly_handles_wrap_and_rejects_conflicting_overlap(self):
        stream, complete, _timestamp, _packet = _reassemble_stream(
            [
                (0xFFFFFFF8, b"abcdefgh", 1, 1),
                (0x00000000, b"ijkl", 2, 2),
            ],
            1024,
        )
        self.assertEqual(stream, b"abcdefghijkl")
        self.assertTrue(complete)

        stream, complete, _timestamp, _packet = _reassemble_stream(
            [
                (100, b"abcdef", 1, 1),
                (103, b"XYZghi", 2, 2),
            ],
            1024,
        )
        self.assertEqual(stream, b"")
        self.assertFalse(complete)

    def test_tls_client_hello_requires_exact_extension_vectors(self):
        valid = bytearray(tls_client_hello("strict.example"))
        extension_length = struct.unpack_from("!H", valid, 50)[0]
        struct.pack_into("!H", valid, 50, extension_length + 1)
        self.assertIsNone(_tls_client_hello(bytes(valid)))

        malformed_sni = bytearray(tls_client_hello("strict.example"))
        name_list_length = struct.unpack_from("!H", malformed_sni, 56)[0]
        struct.pack_into("!H", malformed_sni, 56, name_list_length - 1)
        self.assertIsNone(_tls_client_hello(bytes(malformed_sni)))

    def test_tls_client_hello_can_span_consecutive_tls_records(self):
        handshake = tls_client_hello("records.example")[5:]
        split = 24
        records = (
            b"\x16\x03\x03" + split.to_bytes(2, "big") + handshake[:split]
            + b"\x16\x03\x03" + (len(handshake) - split).to_bytes(2, "big") + handshake[split:]
        )
        observation = _tls_client_hello(records)
        self.assertIsNotNone(observation)
        self.assertEqual(observation["server_name"], "records.example")

    def test_malformed_certificate_list_does_not_emit_partial_fingerprint(self):
        first = b"\x30\x01\x00"
        entries = len(first).to_bytes(3, "big") + first + b"\x00\x00\x08bad"
        body = len(entries).to_bytes(3, "big") + entries
        handshake = b"\x0b" + len(body).to_bytes(3, "big") + body
        record = b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
        self.assertEqual(_tls_certificates(record), [])

    def test_ipv6_udp_flow_is_supported(self):
        packet = ethernet_ipv6(
            udp_packet(1000, 2000, b"ipv6"), protocol=17,
            source="2001:db8::1", destination="2001:db8::2",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ipv6.pcap"
            path.write_bytes(pcap_bytes([packet]))
            result = analyze_packet_capture(path)
        self.assertEqual(result.flows[0].source, "2001:db8::1")
        self.assertEqual(result.flows[0].destination_port, 2000)

    def test_ja4_follows_sorted_cipher_and_extension_rules(self):
        hello = tls_client_hello_ja4("ja4.example")
        packet = ethernet_ipv4(tcp_packet(50000, 443, hello), protocol=6,
                               source="192.0.2.10", destination="198.51.100.20")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ja4.pcap"
            path.write_bytes(pcap_bytes([packet]))
            result = analyze_packet_capture(path)
        observation = result.tls_observations[0]
        cipher_text, extension_text, signature_text = "1301,1302", "000d,002b", "0403,0804"
        expected = ("t13d0204h2_" + hashlib.sha256(cipher_text.encode()).hexdigest()[:12]
                    + "_" + hashlib.sha256(f"{extension_text}_{signature_text}".encode()).hexdigest()[:12])
        self.assertEqual(observation.ja4, expected)
        self.assertEqual(observation.ja4_raw,
                         f"t13d0204h2_{cipher_text}_{extension_text}_{signature_text}")

    def test_extracts_server_hello_and_plaintext_certificate_fingerprint(self):
        certificate = b"\x30\x05\x02\x03\x01\x02\x03"
        flight = tls_server_flight(certificate)
        packets = [ethernet_ipv4(
            tcp_packet(443, 50000, flight, 900), protocol=6,
            source="198.51.100.20", destination="192.0.2.10",
        )]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tls-server.pcap"
            path.write_bytes(pcap_bytes(packets))
            result = analyze_packet_capture(path)
        server = result.tls_server_observations[0]
        self.assertEqual(server.selected_version, "0x0304")
        self.assertEqual(server.selected_cipher, "0x1301")
        self.assertEqual(server.extension_types, (43,))
        observed = result.tls_certificates[0]
        self.assertEqual(observed.der_length, len(certificate))
        self.assertEqual(observed.sha256, hashlib.sha256(certificate).hexdigest())
        categories = {item.category for item in result.review_queue}
        self.assertIn("tls_server_hello", categories)
        self.assertIn("tls_certificate", categories)

    def test_reassembles_out_of_order_ipv4_fragments(self):
        datagram = udp_packet(53000, 53, dns_query("fragment.example"))
        first_length = 16
        packets = [
            ethernet_ipv4_fragment(
                datagram[first_length:], protocol=17, source="192.0.2.10", destination="198.51.100.53",
                identification=77, offset=first_length, more=False,
            ),
            ethernet_ipv4_fragment(
                datagram[:first_length], protocol=17, source="192.0.2.10", destination="198.51.100.53",
                identification=77, offset=0, more=True,
            ),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fragments.pcap"
            path.write_bytes(pcap_bytes(packets))
            result = analyze_packet_capture(path)
        self.assertEqual(result.dns_queries[0].name, "fragment.example")
        self.assertFalse(result.truncated)

    def test_ipv6_extension_header_is_walked(self):
        udp = udp_packet(1000, 2000, b"extension")
        hop_by_hop = bytes([17, 0]) + b"\0" * 6
        packet = ethernet_ipv6(
            hop_by_hop + udp, protocol=0,
            source="2001:db8::1", destination="2001:db8::2",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ipv6-extension.pcap"
            path.write_bytes(pcap_bytes([packet]))
            result = analyze_packet_capture(path)
        self.assertEqual(result.protocol_counts, {"udp": 1})
        self.assertEqual(result.flows[0].destination_port, 2000)

    def test_ipv6_fragment_reserved_bits_are_not_treated_as_atomic(self):
        udp = udp_packet(1000, 2000, b"reserved")
        fragment = bytes([17, 0]) + struct.pack("!H", 0x0002) + b"\0" * 4
        packet = ethernet_ipv6(
            fragment + udp, protocol=44,
            source="2001:db8::1", destination="2001:db8::2",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ipv6-fragment-reserved.pcap"
            path.write_bytes(pcap_bytes([packet]))
            result = analyze_packet_capture(path)
        self.assertEqual(result.protocol_counts, {"ip": 1})
        self.assertIsNone(result.flows[0].destination_port)

    def test_quick_triage_exposes_packet_result_and_recommendations(self):
        packet = ethernet_ipv4(
            udp_packet(10, 20, b"data"), protocol=17,
            source="192.0.2.1", destination="192.0.2.2",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.pcap"
            path.write_bytes(pcap_bytes([packet]))
            result = analyze_file(path)
        self.assertEqual(result.packet_analysis["packet_count"], 1)
        self.assertEqual(result.recommendations[0].plugin_id, "wireshark.tshark")

    def test_malformed_capture_and_limits_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.pcap"
            path.write_bytes(b"bad")
            with self.assertRaises(PacketAnalysisError):
                analyze_packet_capture(path)
        with self.assertRaises(ValueError):
            analyze_packet_capture("missing", max_packets=0)
        with self.assertRaises(ValueError):
            analyze_packet_capture("missing", max_streams=0)


if __name__ == "__main__":
    unittest.main()
