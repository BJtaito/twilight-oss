from __future__ import annotations

import ipaddress
import hashlib
import struct
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterator


class PacketAnalysisError(ValueError):
    """Raised when a bounded offline capture cannot be parsed safely."""


@dataclass(frozen=True, slots=True)
class NetworkFlow:
    protocol: str
    source: str
    source_port: int | None
    destination: str
    destination_port: int | None
    packets: int
    bytes: int


@dataclass(frozen=True, slots=True)
class DnsQuery:
    timestamp_ns: int
    packet_index: int
    source: str
    destination: str
    name: str
    query_type: int


@dataclass(frozen=True, slots=True)
class HttpObservation:
    timestamp_ns: int
    packet_index: int
    source: str
    destination: str
    method: str
    host: str
    path: str


@dataclass(frozen=True, slots=True)
class TlsObservation:
    timestamp_ns: int
    packet_index: int
    source: str
    destination: str
    server_name: str
    legacy_version: str
    supported_versions: tuple[str, ...]
    cipher_suites: tuple[str, ...]
    extension_types: tuple[int, ...]
    ja3: str
    ja3_hash: str
    ja4: str
    ja4_raw: str


@dataclass(frozen=True, slots=True)
class TlsServerObservation:
    timestamp_ns: int
    packet_index: int
    source: str
    destination: str
    legacy_version: str
    selected_version: str
    selected_cipher: str
    extension_types: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class TlsCertificateObservation:
    timestamp_ns: int
    packet_index: int
    source: str
    destination: str
    certificate_index: int
    der_length: int
    sha256: str


@dataclass(frozen=True, slots=True)
class NetworkReviewItem:
    risk: str
    category: str
    source: str
    destination: str
    value: str
    reason: str
    uncertainty: str


@dataclass(frozen=True, slots=True)
class NetworkTimelineItem:
    timestamp_ns: int
    relative_ms: float
    packet_index: int
    category: str
    source: str
    destination: str
    summary: str
    details: str


@dataclass(frozen=True, slots=True)
class PacketAnalysisResult:
    format: str
    link_types: tuple[int, ...]
    packet_count: int
    captured_bytes: int
    protocol_counts: dict[str, int]
    flows: tuple[NetworkFlow, ...]
    dns_queries: tuple[DnsQuery, ...]
    http_observations: tuple[HttpObservation, ...]
    tls_observations: tuple[TlsObservation, ...]
    tls_server_observations: tuple[TlsServerObservation, ...]
    tls_certificates: tuple[TlsCertificateObservation, ...]
    review_queue: tuple[NetworkReviewItem, ...]
    network_timeline: tuple[NetworkTimelineItem, ...]
    truncated: bool
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "link_types": list(self.link_types),
            "packet_count": self.packet_count,
            "captured_bytes": self.captured_bytes,
            "protocol_counts": dict(self.protocol_counts),
            "flows": [asdict(item) for item in self.flows],
            "dns_queries": [asdict(item) for item in self.dns_queries],
            "http_observations": [asdict(item) for item in self.http_observations],
            "tls_observations": [asdict(item) for item in self.tls_observations],
            "tls_server_observations": [asdict(item) for item in self.tls_server_observations],
            "tls_certificates": [asdict(item) for item in self.tls_certificates],
            "review_queue": [asdict(item) for item in self.review_queue],
            "network_timeline": [asdict(item) for item in self.network_timeline],
            "truncated": self.truncated,
            "limitations": list(self.limitations),
        }


def analyze_packet_capture(
    path: str | Path,
    *,
    max_file_bytes: int = 256 * 1024 * 1024,
    max_packets: int = 100_000,
    max_flows: int = 20_000,
    max_observations: int = 10_000,
    max_streams: int = 5_000,
    max_stream_bytes: int = 1024 * 1024,
) -> PacketAnalysisResult:
    if not 4096 <= max_file_bytes <= 2 * 1024 * 1024 * 1024:
        raise ValueError("max_file_bytes is out of range")
    if not 1 <= max_packets <= 1_000_000 or not 1 <= max_flows <= 100_000:
        raise ValueError("packet or flow limit is out of range")
    if not 1 <= max_observations <= 100_000:
        raise ValueError("max_observations is out of range")
    if not 1 <= max_streams <= 50_000 or not 4096 <= max_stream_bytes <= 16 * 1024 * 1024:
        raise ValueError("TCP stream limits are out of range")
    target = Path(path).expanduser().resolve()
    size = target.stat().st_size
    if size > max_file_bytes:
        raise PacketAnalysisError(f"capture exceeds file limit of {max_file_bytes} bytes")
    payload = target.read_bytes()
    capture_format, packets, link_types = _capture_packets(
        payload,
        packet_limit=max_packets + 1,
    )
    protocol_counts: dict[str, int] = {}
    flow_counts: dict[tuple[str, str, int | None, str, int | None], list[int]] = {}
    dns: list[DnsQuery] = []
    http: list[HttpObservation] = []
    tls: list[TlsObservation] = []
    tls_servers: list[TlsServerObservation] = []
    tls_certificates: list[TlsCertificateObservation] = []
    tcp_segments: dict[tuple[str, int, str, int], list[tuple[int, bytes, int, int]]] = {}
    ipv4_fragments = _IPv4FragmentReassembler()
    packet_count = captured_bytes = 0
    truncated = False
    for link_type, packet, timestamp_ns in packets:
        if packet_count >= max_packets:
            truncated = True
            break
        packet_count += 1
        captured_bytes += len(packet)
        decoded = _decode_packet(link_type, packet, ipv4_fragments)
        if decoded is None:
            protocol_counts["other"] = protocol_counts.get("other", 0) + 1
            continue
        protocol, source, source_port, destination, destination_port, application, sequence = decoded
        protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1
        key = (protocol, source, source_port, destination, destination_port)
        if key in flow_counts:
            flow_counts[key][0] += 1
            flow_counts[key][1] += len(packet)
        elif len(flow_counts) < max_flows:
            flow_counts[key] = [1, len(packet)]
        else:
            truncated = True
        if protocol == "udp" and (source_port == 53 or destination_port == 53) and len(dns) < max_observations:
            query = _dns_query(application)
            if query is not None:
                dns.append(DnsQuery(timestamp_ns, packet_count, source, destination, query[0], query[1]))
        if protocol == "tcp" and application and sequence is not None:
            stream_key = (source, int(source_port), destination, int(destination_port))
            if stream_key in tcp_segments:
                if len(tcp_segments[stream_key]) < 4096:
                    tcp_segments[stream_key].append((sequence, application, timestamp_ns, packet_count))
                else:
                    truncated = True
            elif len(tcp_segments) < max_streams:
                tcp_segments[stream_key] = [(sequence, application, timestamp_ns, packet_count)]
            else:
                truncated = True
    for (source, _source_port, destination, _destination_port), segments in tcp_segments.items():
        stream, complete, timestamp_ns, packet_index = _reassemble_stream(segments, max_stream_bytes)
        if not complete:
            truncated = True
        if len(http) < max_observations:
            observation = _http_observation(stream)
            if observation is not None:
                http.append(HttpObservation(timestamp_ns, packet_index, source, destination, *observation))
        if len(tls) < max_observations:
            observation = _tls_client_hello(stream)
            if observation is not None:
                tls.append(TlsObservation(timestamp_ns, packet_index, source, destination, **observation))
        if len(tls_servers) < max_observations:
            observation = _tls_server_hello(stream)
            if observation is not None:
                tls_servers.append(TlsServerObservation(timestamp_ns, packet_index, source, destination, **observation))
        remaining = max_observations - len(tls_certificates)
        if remaining > 0:
            for index, der in _tls_certificates(stream)[:remaining]:
                tls_certificates.append(TlsCertificateObservation(
                    timestamp_ns, packet_index, source, destination, index, len(der), hashlib.sha256(der).hexdigest(),
                ))
    if ipv4_fragments.pending or ipv4_fragments.truncated:
        truncated = True
    review_queue = _network_review_queue(
        dns, http, tls, tls_servers, tls_certificates, max_observations,
    )
    network_timeline = _network_timeline(dns, http, tls, tls_servers, tls_certificates, max_observations)
    flows = tuple(
        NetworkFlow(*key, counts[0], counts[1])
        for key, counts in sorted(flow_counts.items(), key=lambda item: (-item[1][0], item[0]))
    )
    return PacketAnalysisResult(
        capture_format, tuple(sorted(link_types)), packet_count, captured_bytes,
        protocol_counts, flows, tuple(dns), tuple(http), tuple(tls),
        tuple(tls_servers), tuple(tls_certificates), review_queue, network_timeline,
        truncated, _LIMITATIONS,
    )


def _capture_packets(
    payload: bytes,
    *,
    packet_limit: int,
) -> tuple[str, Iterator[tuple[int, bytes, int]], set[int]]:
    if not 2 <= packet_limit <= 1_000_001:
        raise ValueError("packet_limit is out of range")
    if len(payload) < 4:
        raise PacketAnalysisError("capture header is truncated")
    magic = payload[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    elif magic == b"\x0a\x0d\x0d\x0a":
        packets, links = _pcapng_packets(payload, packet_limit=packet_limit)
        return "pcapng", iter(packets), links
    else:
        raise PacketAnalysisError("unsupported PCAP/PCAPNG magic")
    if len(payload) < 24:
        raise PacketAnalysisError("PCAP global header is truncated")
    link_type = struct.unpack_from(f"{endian}I", payload, 20)[0]
    timestamp_divisor = 1_000_000_000 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1_000_000
    packets = []
    offset = 24
    while offset < len(payload):
        if offset + 16 > len(payload):
            raise PacketAnalysisError("PCAP packet header is truncated")
        seconds, fraction, captured = struct.unpack_from(f"{endian}III", payload, offset)[0:3]
        offset += 16
        if captured > 16 * 1024 * 1024 or offset + captured > len(payload):
            raise PacketAnalysisError("PCAP packet data is truncated or unreasonable")
        timestamp_ns = seconds * 1_000_000_000 + (fraction * 1_000_000_000 // timestamp_divisor)
        packets.append((link_type, payload[offset : offset + captured], timestamp_ns))
        offset += captured
        if len(packets) >= packet_limit:
            break
    return "pcap", iter(packets), {link_type}


def _pcapng_packets(
    payload: bytes,
    *,
    packet_limit: int,
) -> tuple[list[tuple[int, bytes, int]], set[int]]:
    packets: list[tuple[int, bytes, int]] = []
    interfaces: list[tuple[int, int]] = []
    links: set[int] = set()
    offset, endian = 0, "<"
    while offset < len(payload):
        if offset + 12 > len(payload):
            raise PacketAnalysisError("PCAPNG block is truncated")
        block_type = struct.unpack_from(f"{endian}I", payload, offset)[0]
        if payload[offset : offset + 4] == b"\x0a\x0d\x0d\x0a":
            marker = payload[offset + 8 : offset + 12]
            endian = "<" if marker == b"\x4d\x3c\x2b\x1a" else ">" if marker == b"\x1a\x2b\x3c\x4d" else ""
            if not endian:
                raise PacketAnalysisError("PCAPNG byte-order magic is invalid")
            block_type = 0x0A0D0D0A
        length = struct.unpack_from(f"{endian}I", payload, offset + 4)[0]
        if length < 12 or length % 4 or offset + length > len(payload):
            raise PacketAnalysisError("PCAPNG block length is invalid")
        if struct.unpack_from(f"{endian}I", payload, offset + length - 4)[0] != length:
            raise PacketAnalysisError("PCAPNG block length trailer does not match")
        if block_type == 0x0A0D0D0A:
            if length < 28:
                raise PacketAnalysisError("PCAPNG section header is truncated")
            interfaces.clear()
        elif block_type == 1:
            if length < 20:
                raise PacketAnalysisError("PCAPNG interface block is truncated")
            link_type = struct.unpack_from(f"{endian}H", payload, offset + 8)[0]
            resolution = 1_000_000
            option = offset + 16
            while option + 4 <= offset + length - 4:
                code, option_length = struct.unpack_from(f"{endian}HH", payload, option)
                option += 4
                if code == 0:
                    break
                if option + option_length > offset + length - 4:
                    raise PacketAnalysisError("PCAPNG interface option is truncated")
                if code == 9 and option_length == 1:
                    value = payload[option]
                    resolution = (2 ** (value & 0x7F)) if value & 0x80 else (10 ** value)
                option += (option_length + 3) & ~3
            interfaces.append((link_type, resolution))
            links.add(link_type)
        elif block_type == 6:
            if length < 32:
                raise PacketAnalysisError("PCAPNG enhanced packet block is truncated")
            interface_id, captured = struct.unpack_from(f"{endian}II", payload, offset + 8)[0], struct.unpack_from(f"{endian}I", payload, offset + 20)[0]
            if interface_id >= len(interfaces) or captured > length - 32:
                raise PacketAnalysisError("PCAPNG packet references invalid interface or length")
            link_type, resolution = interfaces[interface_id]
            timestamp_high, timestamp_low = struct.unpack_from(f"{endian}II", payload, offset + 12)
            ticks = (timestamp_high << 32) | timestamp_low
            timestamp_ns = ticks * 1_000_000_000 // resolution
            packets.append((link_type, payload[offset + 28 : offset + 28 + captured], timestamp_ns))
            if len(packets) >= packet_limit:
                break
        offset += length
    return packets, links


class _IPv4FragmentReassembler:
    """Bounded first-seen-wins IPv4 fragment reassembly for offline triage."""

    def __init__(self, max_datagrams: int = 4096, max_fragments: int = 256, max_bytes: int = 1024 * 1024):
        self._items: dict[tuple[bytes, bytes, int, int], dict[str, Any]] = {}
        self.max_datagrams = max_datagrams
        self.max_fragments = max_fragments
        self.max_bytes = max_bytes
        self.truncated = False

    @property
    def pending(self) -> bool:
        return bool(self._items)

    def add(self, key: tuple[bytes, bytes, int, int], offset: int, more: bool, payload: bytes) -> bytes | None:
        if key not in self._items:
            if len(self._items) >= self.max_datagrams:
                self.truncated = True
                return None
            self._items[key] = {"parts": {}, "end": None, "bytes": 0}
        item = self._items[key]
        parts: dict[int, bytes] = item["parts"]
        if offset in parts:
            if parts[offset] != payload:
                self.truncated = True
            return None
        if len(parts) >= self.max_fragments or item["bytes"] + len(payload) > self.max_bytes:
            self.truncated = True
            self._items.pop(key, None)
            return None
        # Ambiguous overlaps are rejected instead of guessing which bytes win.
        end = offset + len(payload)
        if any(offset < old + len(data) and old < end for old, data in parts.items()):
            self.truncated = True
            self._items.pop(key, None)
            return None
        parts[offset] = payload
        item["bytes"] += len(payload)
        if not more:
            item["end"] = end
        expected_end = item["end"]
        if expected_end is None:
            return None
        cursor = 0
        output = bytearray()
        for start, data in sorted(parts.items()):
            if start != cursor:
                return None
            output.extend(data)
            cursor += len(data)
        if cursor != expected_end:
            return None
        self._items.pop(key, None)
        return bytes(output)


def _decode_packet(link_type: int, packet: bytes, fragments: _IPv4FragmentReassembler | None = None):
    if link_type != 1 or len(packet) < 14:
        return None
    ether_type = struct.unpack_from("!H", packet, 12)[0]
    offset = 14
    if ether_type == 0x8100 and len(packet) >= 18:
        ether_type, offset = struct.unpack_from("!H", packet, 16)[0], 18
    if ether_type == 0x86DD:
        return _decode_ipv6(packet, offset)
    if ether_type != 0x0800 or len(packet) < offset + 20:
        return None
    ihl = (packet[offset] & 0x0F) * 4
    if ihl < 20 or len(packet) < offset + ihl:
        return None
    total_length = struct.unpack_from("!H", packet, offset + 2)[0]
    if total_length < ihl or offset + total_length > len(packet):
        return None
    protocol = packet[offset + 9]
    source_bytes = packet[offset + 12 : offset + 16]
    destination_bytes = packet[offset + 16 : offset + 20]
    source = str(ipaddress.ip_address(source_bytes))
    destination = str(ipaddress.ip_address(destination_bytes))
    transport = offset + ihl
    flags_offset = struct.unpack_from("!H", packet, offset + 6)[0]
    fragment_offset = (flags_offset & 0x1FFF) * 8
    more_fragments = bool(flags_offset & 0x2000)
    transport_payload = packet[transport : offset + total_length]
    if fragment_offset or more_fragments:
        if fragments is None:
            return None
        identification = struct.unpack_from("!H", packet, offset + 4)[0]
        transport_payload = fragments.add(
            (source_bytes, destination_bytes, protocol, identification),
            fragment_offset, more_fragments, transport_payload,
        )
        if transport_payload is None:
            return None
    return _decode_transport(protocol, source, destination, transport_payload)


def _decode_transport(protocol: int, source: str, destination: str, payload: bytes):
    if protocol == 6 and len(payload) >= 20:
        transport = 0
        source_port, destination_port, sequence = struct.unpack_from("!HHI", payload, transport)
        data_offset = (payload[transport + 12] >> 4) * 4
        if data_offset < 20 or transport + data_offset > len(payload):
            return None
        return "tcp", source, source_port, destination, destination_port, payload[data_offset:], sequence
    if protocol == 17 and len(payload) >= 8:
        source_port, destination_port = struct.unpack_from("!HH", payload, 0)
        return "udp", source, source_port, destination, destination_port, payload[8:], None
    return "ip", source, None, destination, None, b"", None


def _decode_ipv6(packet: bytes, offset: int):
    if len(packet) < offset + 40 or packet[offset] >> 4 != 6:
        return None
    next_header = packet[offset + 6]
    source = str(ipaddress.ip_address(packet[offset + 8 : offset + 24]))
    destination = str(ipaddress.ip_address(packet[offset + 24 : offset + 40]))
    payload_length = struct.unpack_from("!H", packet, offset + 4)[0]
    end = offset + 40 + payload_length
    if end > len(packet):
        return None
    transport = offset + 40
    for _ in range(8):
        if next_header in (0, 43, 60):
            if transport + 2 > end:
                return None
            following = packet[transport]
            length = (packet[transport + 1] + 1) * 8
        elif next_header == 51:  # Authentication Header
            if transport + 2 > end:
                return None
            following = packet[transport]
            length = (packet[transport + 1] + 2) * 4
        elif next_header == 44:  # Only atomic fragments; fragmented IPv6 needs a separate reassembler.
            if transport + 8 > end:
                return None
            following = packet[transport]
            fragment_bits = struct.unpack_from("!H", packet, transport + 2)[0]
            if fragment_bits != 0:
                return "ip", source, None, destination, None, b"", None
            length = 8
        else:
            break
        if length < 8 or transport + length > end:
            return None
        next_header = following
        transport += length
    return _decode_transport(next_header, source, destination, packet[transport:end])


def _dns_query(payload: bytes) -> tuple[str, int] | None:
    if len(payload) < 17 or struct.unpack_from("!H", payload, 4)[0] < 1:
        return None
    labels, offset = [], 12
    for _ in range(128):
        if offset >= len(payload):
            return None
        length = payload[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0 or length > 63 or offset + length > len(payload):
            return None
        labels.append(payload[offset : offset + length].decode("ascii", "replace"))
        offset += length
    if not labels or offset + 4 > len(payload):
        return None
    return ".".join(labels), struct.unpack_from("!H", payload, offset)[0]


def _http_observation(payload: bytes) -> tuple[str, str, str] | None:
    if len(payload) < 14:
        return None
    head = payload[:16384].decode("iso-8859-1", "replace")
    lines = head.split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) != 3 or parts[0] not in {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"}:
        return None
    host = next((line[5:].strip() for line in lines[1:128] if line.lower().startswith("host:")), "")
    return parts[0], host, parts[1]


def _reassemble_stream(
    segments: list[tuple[int, bytes, int, int]], max_bytes: int
) -> tuple[bytes, bool, int, int]:
    if not segments:
        return b"", True, 0, 0
    anchor = min(segments, key=lambda item: item[3])[0]

    def relative_sequence(sequence: int) -> int:
        difference = (sequence - anchor) & 0xFFFFFFFF
        return difference - 0x100000000 if difference >= 0x80000000 else difference

    ordered = sorted(
        segments,
        key=lambda item: (relative_sequence(item[0]), item[3]),
    )
    timestamp_ns, packet_index = min((item[2], item[3]) for item in segments)
    output = bytearray()
    stream_start = relative_sequence(ordered[0][0])
    expected = stream_start
    complete = True
    for sequence, payload, _timestamp_ns, _packet_index in ordered:
        relative = relative_sequence(sequence)
        if relative > expected:
            complete = False
            break
        overlap = max(0, expected - relative)
        if overlap:
            existing_offset = relative - stream_start
            comparable = min(overlap, len(payload))
            if (
                existing_offset < 0
                or bytes(output[existing_offset : existing_offset + comparable])
                != payload[:comparable]
            ):
                return b"", False, timestamp_ns, packet_index
        if overlap >= len(payload):
            continue
        remaining = payload[overlap:]
        available = max_bytes - len(output)
        if len(remaining) > available:
            output.extend(remaining[:available])
            complete = False
            break
        output.extend(remaining)
        expected = relative + len(payload)
    return bytes(output), complete, timestamp_ns, packet_index


def _tls_client_hello(payload: bytes) -> dict[str, Any] | None:
    hello = next(
        (body for handshake_type, body in _tls_handshake_messages(payload)
         if handshake_type == 1),
        None,
    )
    if hello is None or len(hello) < 42:
        return None
    payload = hello
    end = len(payload)
    legacy_version = f"0x{payload[0]:02x}{payload[1]:02x}"
    offset = 2 + 32
    if offset >= end:
        return None
    session_length = payload[offset]
    offset += 1 + session_length
    if offset + 2 > end:
        return None
    cipher_length = struct.unpack_from("!H", payload, offset)[0]
    if cipher_length % 2 or offset + 2 + cipher_length > end:
        return None
    ciphers = [struct.unpack_from("!H", payload, cursor)[0]
               for cursor in range(offset + 2, offset + 2 + cipher_length, 2)]
    offset += 2 + cipher_length
    if offset >= end:
        return None
    compression_length = payload[offset]
    offset += 1 + compression_length
    if offset + 2 > end:
        return None
    extensions_length = struct.unpack_from("!H", payload, offset)[0]
    offset += 2
    extensions_end = offset + extensions_length
    if extensions_end != end:
        return None
    extension_types: list[int] = []
    supported_versions: list[int] = []
    groups: list[int] = []
    point_formats: list[int] = []
    signature_algorithms: list[int] = []
    first_alpn = b""
    server_name = ""
    while offset + 4 <= extensions_end:
        extension_type, extension_length = struct.unpack_from("!HH", payload, offset)
        offset += 4
        if offset + extension_length > extensions_end:
            return None
        extension_types.append(extension_type)
        extension_data = payload[offset : offset + extension_length]
        if extension_type == 0:
            if extension_length < 5:
                return None
            data = extension_data
            list_length = struct.unpack_from("!H", data, 0)[0]
            if list_length + 2 != len(data):
                return None
            cursor = 2
            while cursor < len(data):
                if cursor + 3 > len(data):
                    return None
                name_type = data[cursor]
                name_length = struct.unpack_from("!H", data, cursor + 1)[0]
                cursor += 3
                if cursor + name_length > len(data):
                    return None
                if name_type == 0 and not server_name:
                    server_name = data[cursor : cursor + name_length].decode("ascii", "replace")
                cursor += name_length
        elif extension_type == 10:
            if extension_length < 2:
                return None
            group_length = struct.unpack_from("!H", extension_data, 0)[0]
            if group_length % 2 or group_length + 2 != len(extension_data):
                return None
            groups = [struct.unpack_from("!H", extension_data, cursor)[0]
                      for cursor in range(2, 2 + group_length, 2)]
        elif extension_type == 11:
            if extension_length < 1:
                return None
            format_length = extension_data[0]
            if format_length + 1 != len(extension_data):
                return None
            point_formats = list(extension_data[1 : 1 + format_length])
        elif extension_type == 13:
            if extension_length < 2:
                return None
            algorithms_length = struct.unpack_from("!H", extension_data, 0)[0]
            if algorithms_length % 2 or algorithms_length + 2 != len(extension_data):
                return None
            signature_algorithms = [struct.unpack_from("!H", extension_data, cursor)[0]
                                    for cursor in range(2, 2 + algorithms_length, 2)]
        elif extension_type == 16:
            if extension_length < 3:
                return None
            protocols_length = struct.unpack_from("!H", extension_data, 0)[0]
            if protocols_length + 2 != len(extension_data):
                return None
            cursor = 2
            while cursor < len(extension_data):
                protocol_length = extension_data[cursor]
                cursor += 1
                if not protocol_length or cursor + protocol_length > len(extension_data):
                    return None
                if not first_alpn:
                    first_alpn = extension_data[cursor : cursor + protocol_length]
                cursor += protocol_length
        elif extension_type == 43:
            if extension_length < 1:
                return None
            version_length = extension_data[0]
            if not version_length or version_length % 2 or version_length + 1 != len(extension_data):
                return None
            supported_versions = [struct.unpack_from("!H", extension_data, cursor)[0]
                                  for cursor in range(1, 1 + version_length, 2)]
        offset += extension_length
    if offset != extensions_end:
        return None
    filtered_ciphers = [value for value in ciphers if not _is_grease(value)]
    filtered_extensions = [value for value in extension_types if not _is_grease(value)]
    filtered_groups = [value for value in groups if not _is_grease(value)]
    ja3 = ",".join((
        str(int(legacy_version, 16)),
        "-".join(map(str, filtered_ciphers)),
        "-".join(map(str, filtered_extensions)),
        "-".join(map(str, filtered_groups)),
        "-".join(map(str, point_formats)),
    ))
    ja4, ja4_raw = _ja4_fingerprint(
        int(legacy_version, 16), supported_versions, bool(server_name), filtered_ciphers,
        filtered_extensions, first_alpn, signature_algorithms,
    )
    return {
        "server_name": server_name,
        "legacy_version": legacy_version,
        "supported_versions": tuple(f"0x{value:04x}" for value in supported_versions),
        "cipher_suites": tuple(f"0x{value:04x}" for value in filtered_ciphers),
        "extension_types": tuple(filtered_extensions),
        "ja3": ja3,
        "ja3_hash": hashlib.md5(ja3.encode("ascii")).hexdigest(),
        "ja4": ja4,
        "ja4_raw": ja4_raw,
    }


def _ja4_fingerprint(
    legacy_version: int, supported_versions: list[int], has_sni: bool,
    ciphers: list[int], extensions: list[int], first_alpn: bytes,
    signature_algorithms: list[int],
) -> tuple[str, str]:
    """Build the JA4 TLS-over-TCP client fingerprint and sorted raw form."""
    versions = [value for value in supported_versions if not _is_grease(value)]
    selected_version = max(versions, default=legacy_version)
    version_code = {
        0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10",
        0x0300: "s3", 0x0002: "s2", 0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3",
    }.get(selected_version, "00")
    if not first_alpn:
        alpn_code = "00"
    elif all(value < 128 and chr(value).isalnum() for value in (first_alpn[0], first_alpn[-1])):
        alpn_code = chr(first_alpn[0]) + chr(first_alpn[-1])
    else:
        encoded = first_alpn.hex()
        alpn_code = encoded[0] + encoded[-1]
    prefix = (f"t{version_code}{'d' if has_sni else 'i'}"
              f"{min(len(ciphers), 99):02d}{min(len(extensions), 99):02d}{alpn_code}")
    cipher_text = ",".join(f"{value:04x}" for value in sorted(ciphers))
    hashed_extensions = sorted(value for value in extensions if value not in (0, 16))
    extension_text = ",".join(f"{value:04x}" for value in hashed_extensions)
    signatures_text = ",".join(f"{value:04x}" for value in signature_algorithms if not _is_grease(value))
    extension_signature_text = extension_text + (f"_{signatures_text}" if signatures_text else "")
    cipher_hash = hashlib.sha256(cipher_text.encode("ascii")).hexdigest()[:12] if cipher_text else "0" * 12
    extension_hash = (hashlib.sha256(extension_signature_text.encode("ascii")).hexdigest()[:12]
                      if extension_text else "0" * 12)
    raw = f"{prefix}_{cipher_text}_{extension_text}" + (f"_{signatures_text}" if signatures_text else "")
    return f"{prefix}_{cipher_hash}_{extension_hash}", raw


def _tls_server_hello(payload: bytes) -> dict[str, Any] | None:
    """Parse a complete, plaintext ServerHello from a reassembled TCP direction."""
    for handshake_type, body in _tls_handshake_messages(payload):
        if handshake_type != 2 or len(body) < 38:
            continue
        legacy_version = struct.unpack_from("!H", body, 0)[0]
        offset = 2 + 32
        session_length = body[offset]
        offset += 1 + session_length
        if offset + 3 > len(body):
            return None
        selected_cipher = struct.unpack_from("!H", body, offset)[0]
        offset += 3  # cipher suite and legacy compression method
        extension_types: list[int] = []
        selected_version = legacy_version
        if offset < len(body):
            if offset + 2 > len(body):
                return None
            extensions_length = struct.unpack_from("!H", body, offset)[0]
            offset += 2
            if offset + extensions_length != len(body):
                return None
            end = offset + extensions_length
            while offset + 4 <= end:
                extension_type, extension_length = struct.unpack_from("!HH", body, offset)
                offset += 4
                if offset + extension_length > end:
                    return None
                data = body[offset : offset + extension_length]
                extension_types.append(extension_type)
                if extension_type == 43 and len(data) == 2:
                    selected_version = struct.unpack_from("!H", data, 0)[0]
                offset += extension_length
        return {
            "legacy_version": f"0x{legacy_version:04x}",
            "selected_version": f"0x{selected_version:04x}",
            "selected_cipher": f"0x{selected_cipher:04x}",
            "extension_types": tuple(value for value in extension_types if not _is_grease(value)),
        }
    return None


def _tls_certificates(payload: bytes) -> list[tuple[int, bytes]]:
    """Extract bounded DER blobs from plaintext TLS 1.0-1.2 Certificate messages."""
    certificates: list[tuple[int, bytes]] = []
    for handshake_type, body in _tls_handshake_messages(payload):
        if handshake_type != 11 or len(body) < 3:
            continue
        list_length = int.from_bytes(body[:3], "big")
        if list_length != len(body) - 3:
            continue
        offset = 3
        message_certificates: list[bytes] = []
        valid = True
        while offset < len(body) and len(certificates) + len(message_certificates) < 128:
            if offset + 3 > len(body):
                valid = False
                break
            der_length = int.from_bytes(body[offset : offset + 3], "big")
            offset += 3
            if der_length < 1 or der_length > 4 * 1024 * 1024 or offset + der_length > len(body):
                valid = False
                break
            message_certificates.append(body[offset : offset + der_length])
            offset += der_length
        if valid and offset == len(body):
            base_index = len(certificates)
            certificates.extend(
                (base_index + index, der)
                for index, der in enumerate(message_certificates)
            )
    return certificates


def _tls_handshake_messages(payload: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield complete plaintext handshake messages across consecutive TLS records."""
    handshake = bytearray()
    offset = 0
    records = 0
    while offset + 5 <= len(payload) and records < 256:
        content_type = payload[offset]
        record_length = struct.unpack_from("!H", payload, offset + 3)[0]
        offset += 5
        if record_length > 18432 or offset + record_length > len(payload):
            return
        record = payload[offset : offset + record_length]
        offset += record_length
        records += 1
        if content_type != 22:
            continue
        handshake.extend(record)
        if len(handshake) > 8 * 1024 * 1024:
            return
        cursor = 0
        while cursor + 4 <= len(handshake):
            length = int.from_bytes(handshake[cursor + 1 : cursor + 4], "big")
            if length > 4 * 1024 * 1024 or cursor + 4 + length > len(handshake):
                break
            yield handshake[cursor], bytes(handshake[cursor + 4 : cursor + 4 + length])
            cursor += 4 + length
        if cursor:
            del handshake[:cursor]


def _is_grease(value: int) -> bool:
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def _network_review_queue(
    dns: list[DnsQuery], http: list[HttpObservation], tls: list[TlsObservation],
    tls_servers: list[TlsServerObservation], certificates: list[TlsCertificateObservation],
    limit: int,
) -> tuple[NetworkReviewItem, ...]:
    items: list[NetworkReviewItem] = []
    for item in http:
        items.append(NetworkReviewItem(
            "medium", "cleartext_http", item.source, item.destination,
            f"{item.method} http://{item.host}{item.path}",
            "평문 HTTP 요청이 관찰되어 Host·경로·전송 내용을 우선 확인해야 합니다.",
            "캡처에 요청이 존재한다는 의미이며 자격증명 노출이나 악성 통신을 단독으로 확정하지 않습니다.",
        ))
    for item in tls:
        items.append(NetworkReviewItem(
            "low", "tls_client_hello", item.source, item.destination,
            f"{item.server_name} · JA3 {item.ja3_hash}",
            "TLS 목적지와 클라이언트 지문을 다른 캡처·위협 인텔리전스와 비교할 수 있습니다.",
            "JA3는 여러 정상 프로그램이 공유할 수 있으며 암호화된 실제 내용을 보여주지 않습니다.",
        ))
    for item in dns:
        items.append(NetworkReviewItem(
            "low", "dns_query", item.source, item.destination, item.name,
            "질의 도메인을 HTTP·TLS 관찰 및 외부 평판과 교차 확인할 수 있습니다.",
            "DNS 질의만으로 이후 연결 성공이나 악성 여부를 확인할 수 없습니다.",
        ))
    for item in tls_servers:
        items.append(NetworkReviewItem(
            "low", "tls_server_hello", item.source, item.destination,
            f"{item.selected_version} · Cipher {item.selected_cipher}",
            "서버가 선택한 TLS 버전과 Cipher를 클라이언트 제안 및 정책 기준과 비교할 수 있습니다.",
            "ServerHello 메타데이터만으로 인증서 신뢰성이나 통신 내용은 확인할 수 없습니다.",
        ))
    for item in certificates:
        items.append(NetworkReviewItem(
            "low", "tls_certificate", item.source, item.destination,
            f"Certificate #{item.certificate_index} · SHA-256 {item.sha256}",
            "평문 TLS Certificate의 지문을 다른 캡처·인증서 목록과 비교할 수 있습니다.",
            "TLS 1.3 인증서는 암호화되며, 추출된 DER 자체의 신뢰 체인 검증은 수행하지 않습니다.",
        ))
    order = {"high": 0, "medium": 1, "low": 2}
    items.sort(key=lambda item: (order[item.risk], item.category, item.value))
    return tuple(items[:limit])


def _network_timeline(
    dns: list[DnsQuery], http: list[HttpObservation], tls: list[TlsObservation],
    tls_servers: list[TlsServerObservation], certificates: list[TlsCertificateObservation],
    limit: int,
) -> tuple[NetworkTimelineItem, ...]:
    pending: list[tuple[int, int, str, str, str, str, str]] = []
    for item in dns:
        pending.append((item.timestamp_ns, item.packet_index, "dns_query", item.source, item.destination,
                        item.name, f"Query type {item.query_type}"))
    for item in http:
        pending.append((item.timestamp_ns, item.packet_index, "http_request", item.source, item.destination,
                        f"{item.method} {item.host}{item.path}", "평문 HTTP 요청"))
    for item in tls:
        pending.append((item.timestamp_ns, item.packet_index, "tls_client_hello", item.source, item.destination,
                        item.server_name or "SNI 없음", f"JA4 {item.ja4}"))
    for item in tls_servers:
        pending.append((item.timestamp_ns, item.packet_index, "tls_server_hello", item.source, item.destination,
                        f"{item.selected_version} · {item.selected_cipher}", "TLS 서버 선택값"))
    for item in certificates:
        pending.append((item.timestamp_ns, item.packet_index, "tls_certificate", item.source, item.destination,
                        f"Certificate #{item.certificate_index}", f"SHA-256 {item.sha256}"))
    pending.sort(key=lambda item: (item[0], item[1], item[2]))
    if not pending:
        return ()
    origin = pending[0][0]
    return tuple(
        NetworkTimelineItem(timestamp, round((timestamp - origin) / 1_000_000, 3), packet_index,
                            category, source, destination, summary, details)
        for timestamp, packet_index, category, source, destination, summary, details in pending[:limit]
    )


_LIMITATIONS = (
    "대상을 실행하지 않는 오프라인 메타데이터 분석이며 Ethernet·IPv4·IPv6·TCP·UDP의 제한된 범위만 내장 해석합니다.",
    "IPv4 Fragment는 제한적으로 재조립하고 IPv6 Extension Header는 최대 8개까지 순회하지만 IPv6 분할 재조립은 수행하지 않습니다.",
    "TCP 재조립은 방향별 32비트 Sequence를 제한적으로 정규화하지만 손실·큰 Gap·장기 연결·복잡한 재전송을 완전히 처리하지 않습니다.",
    "TLS ClientHello와 ServerHello 메타데이터를 관찰하고 평문 TLS 1.0-1.2 Certificate의 DER 지문을 추출하지만 TLS 1.3 인증서 복호화나 신뢰 체인 검증은 수행하지 않습니다.",
    "관찰된 주소·요청은 캡처 내 사실이며 악성 여부나 취약점을 단독으로 확정하지 않습니다.",
)
