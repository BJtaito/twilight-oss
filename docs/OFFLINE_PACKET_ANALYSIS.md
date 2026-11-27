# Bounded offline packet ingestion

TWILIGHT `0.2.0b15` reads PCAP and PCAPNG captures without executing capture
content or requesting network access.

## Ingestion boundary

The default file limit is 256 MiB and the default decoded Packet limit is
100,000. Classic PCAP and PCAPNG readers materialize at most
`max_packets + 1` packet records. The extra sentinel proves that the configured
limit was exceeded; the analysis loop reports exactly `max_packets` processed
packets and sets `truncated` without first building an unbounded packet list.

Configured limits remain:

| Resource | Default | Hard maximum |
|---|---:|---:|
| Capture file | 256 MiB | 2 GiB |
| Packets | 100,000 | 1,000,000 |
| Flows | 20,000 | 100,000 |
| Observations | 10,000 | 100,000 |
| Directional TCP streams | 5,000 | 50,000 |
| Bytes per reassembled stream | 1 MiB | 16 MiB |

Packet and block lengths are validated before slicing. An early packet-limit
stop is a bounded triage result, not a declaration that unchecked trailing
capture bytes are structurally valid.

## PCAPNG sections

PCAPNG Interface IDs are local to a Section. On every Section Header Block,
TWILIGHT validates the minimum header length and resets the Interface
Description table, including Link Type and `if_tsresol`. A later Section's
Interface 0 therefore cannot inherit Interface 0 from an earlier Section.

The result's `link_types` remains the union of Link Types observed before the
packet bound. Enhanced Packet Blocks must reference an Interface defined in
their current Section; missing or out-of-range IDs fail closed.

## TCP, IPv6 and TLS metadata boundaries

Directional TCP streams normalize 32-bit sequence numbers around the first
observed Segment so a bounded stream can cross sequence zero. Exact duplicate
or byte-identical overlapping retransmissions are accepted; conflicting
overlap is ambiguous and produces no application-layer stream. Packet loss,
large gaps, long-lived connections spanning half the sequence space and
complex retransmission policy remain outside this bounded model.

TLS ClientHello handshakes may span consecutive plaintext TLS records. The
declared Extension block and the SNI, supported-groups, point-format,
signature-algorithm, ALPN and supported-version vectors must consume their
containers exactly before SNI, JA3 or JA4 is emitted. A malformed TLS 1.0-1.2
Certificate list is rejected as a whole rather than yielding earlier partial
fingerprints.

IPv6 Fragment Headers are treated as atomic only when Offset, reserved bits
and the More flag are all zero. TWILIGHT does not reassemble non-atomic IPv6
fragments.

## Analysis and non-claims

The built-in parser performs bounded Ethernet, IPv4/IPv6, TCP/UDP, DNS, HTTP
and TLS metadata analysis, directional TCP reassembly, limited IPv4 fragment
reassembly and timeline construction. It does not fully validate every capture
format feature, recover missing TCP bytes, reassemble IPv6 fragments, decrypt TLS, verify certificate
trust, infer compromise, or replace TShark, Zeek and Suricata.
