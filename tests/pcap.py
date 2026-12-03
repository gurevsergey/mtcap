"""Offline CLI fixtures. Optional --bench writes and reads a >128 MiB synthetic PCAP."""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

BINARY = Path(sys.argv[1]).resolve()
ETH = bytes.fromhex("00112233445566778899aabb0800")
ADDR = socket.inet_aton("192.0.2.1") + socket.inet_aton("192.0.2.2")
HEADER = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1)


def ip(proto, payload, reply=False, df=False, ident=1):
    addr = ADDR[4:] + ADDR[:4] if reply else ADDR
    return struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), ident, 0x4000 if df else 0, 64, proto, 0) + addr + payload


def tcp(seq, ack, flags, data=b"", reply=False):
    ports = (443, 32000) if reply else (32000, 443)
    return ETH + ip(6, struct.pack("!HHIIHHHH", *ports, seq, ack, 0x5000 | flags, 8192, 0, 0) + data, reply)


def udp(a, b, payload):
    return struct.pack("!HHHH", a, b, 8 + len(payload), 0) + payload


def rec(packet, n):
    return struct.pack("<IIII", 1700000000 + n // 1000, (n % 1000) * 1000, len(packet), len(packet)) + packet


def fixtures():
    for seq, ack, flags, data, reply in [(1,0,2,b"",False),(8,2,18,b"",True),(2,9,16,b"",False),
                                           (2,9,24,b"test",False),(2,9,24,b"test",False)]:
        yield tcp(seq, ack, flags, data, reply)
    dns = bytes.fromhex("123401000001000000000000") + b"\x05probe\x04test\0\0\x01\0\x01"
    yield ETH + ip(17, udp(32000,53,dns))
    bootp = struct.pack("!BBBBIHH",1,1,6,0,42,0,0) + bytes(224)
    for stage in (1,2,3,5):
        data = bytes([1 if stage in (1,3) else 2])+bootp[1:] + bytes.fromhex("63825363") + bytes([53,1,stage,255])
        yield ETH + ip(17,udp(68 if stage in (1,3) else 67,67 if stage in (1,3) else 68,data))
    inner = ip(17,udp(30000,30001,b"PMTU"),df=True)
    tunnel = ip(47,bytes.fromhex("00000800")+inner,df=True)
    yield ETH + tunnel
    yield ETH + ip(1,bytes.fromhex("0304000000000500")+tunnel)
    v6 = socket.inet_pton(socket.AF_INET6,"2001:db8::1")+socket.inet_pton(socket.AF_INET6,"2001:db8::2")
    old = struct.pack("!IHBB",6<<28,8,17,64)+v6+udp(32000,32001,b"")
    payload=struct.pack("!BBHI",2,0,0,1280)+old
    yield ETH[:12]+b"\x86\xdd"+struct.pack("!IHBB",6<<28,len(payload),58,64)+v6+payload


def section(interface_ids, packet):
    def block(kind, content):
        content += bytes(-len(content) % 4)
        size = len(content) + 12
        return struct.pack("<II", kind, size) + content + struct.pack("<I", size)

    data = block(0x0a0d0d0a, struct.pack("<IHHq", 0x1a2b3c4d, 1, 0, -1))
    for _ in range(max(interface_ids) + 1):
        data += block(1, struct.pack("<HHI", 1, 0, 262144))
    for ident in interface_ids:
        data += block(6, struct.pack("<IIIII", ident, 0, 1, len(packet), len(packet)) + packet)
    return data


def run():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        def cli(*args, expected=0):
            p=subprocess.run([BINARY,*args],env={**os.environ,"HOME":tmp},capture_output=True,text=True,timeout=180)
            assert p.returncode==expected,(args,p.stderr,p.stdout[-1000:])
            return p.stdout
        file=root/"fixture.pcap"
        packets=list(fixtures())
        file.write_bytes(HEADER+b"".join(rec(p,n) for n,p in enumerate(packets)))
        report=json.loads(cli("report",file,"--json"))
        assert report["packets"]==len(packets) and report["counts"]["tcp_retransmission_frames"]==1,report
        assert report["dns_queries_without_observed_reply"]==1 and report["icmp_errors"],report
        # Outer IPv6 conversations keep their own endpoints in an IPv4-in-IPv6 capture.
        v6 = socket.inet_pton(socket.AF_INET6, "2001:db8::8") + socket.inet_pton(socket.AF_INET6, "2001:db8::9")
        inner = ip(17, udp(32000, 32001, b"example"))
        mixed = ETH[:12] + bytes.fromhex("86dd") + struct.pack("!IHBB", 6 << 28, len(inner), 4, 64) + v6 + inner
        tunnel_file = root / "tunnel.pcap"
        tunnel_file.write_bytes(HEADER + rec(mixed, 0))
        tunnel_report = json.loads(cli("report", tunnel_file, "--json"))
        assert tunnel_report["conversations_bytes"] == [["2001:db8::8 ↔ 2001:db8::9", len(mixed)]]
        assert any(label=="ICMPv6 2:0 from 2001:db8::1" for label,_ in report["icmp_errors"])
        assert report["capture_quality"] is None
        text = cli("report", file)
        assert "\nTCP\n" in text and "\\nTCP" not in text
        identities = root / "sections.pcapng"
        identities.write_bytes(section([0], packets[0]) + section([1, 0, 0], packets[0]))
        counts = json.loads(cli("report", identities, "--json"))["counts"]
        assert counts["matching_frames_distinct_interfaces"] == 2, counts
        assert counts["matching_frames_same_or_unknown_interface"] == 1, counts
        quoted = root / "quoted.pcap"
        quoted.write_bytes(HEADER + rec(ETH + ip(1, bytes.fromhex("0303000000000000") + packets[5][14:]), 1))
        control = json.loads(cli("report", quoted, "--json"))
        assert control["counts"].get("dns_queries", 0) == 0 and control["icmp_errors"]
        dns_query = packets[5][42:]
        answer = dns_query[:2] + bytes.fromhex("8180") + dns_query[4:]
        paired = root / "answered.pcap"
        paired.write_bytes(HEADER + rec(packets[5], 0) + rec(ETH + ip(17, udp(53, 32000, answer), reply=True), 1))
        paired_report = json.loads(cli("report", paired, "--json"))
        assert paired_report["counts"]["dns_answers"] == 1 and paired_report["dns_queries_without_observed_reply"] == 0
        doctor=json.loads(cli("doctor",file,"--json"))["observed_counts_and_frame_numbers"]
        for stage in ["Discover","Offer","Request","ACK"]:
            assert any("DHCP "+stage in k for k in doctor),doctor
        assert any("packet too big" in k for k in doctor) and any("GRE" in k for k in doctor)
        handshake = json.loads(cli("doctor",file,"--src","192.0.2.1","--dst","192.0.2.2","--json"))["observed_counts_and_frame_numbers"]
        assert handshake["TCP stream 0 SYN"][1] == [1] and handshake["TCP stream 0 SYN-ACK"][1] == [2]
        assert any("DNS answer" in k for k in json.loads(cli("doctor",paired,"--json"))["observed_counts_and_frame_numbers"])
        assert "IPv4 DF set" in handshake
        assert 3 in handshake["TCP stream 0 ACK"][1]
        quoted_evidence = json.loads(cli("doctor",quoted,"--json"))["observed_counts_and_frame_numbers"]
        assert not any("DNS" in key for key in quoted_evidence)
        sections = root / "separate-points.pcapng"
        sections.write_bytes(section([0], packets[3]) + section([1], packets[3]))
        assert json.loads(cli("correlate",sections,"--json"))["candidate_count"] == 0
        sections.write_bytes(section([0, 1], packets[3]))
        assert json.loads(cli("correlate",sections,"--json"))["candidate_count"] == 1
        redacted=cli("captures","export",file,"markdown")
        assert "192.0." not in redacted and "probe.test" not in redacted
        broken=root/"broken.pcap"
        broken.write_bytes(file.read_bytes()[:-9])
        cli("report",broken,"--json",expected=1)
        if "--bench" in sys.argv:
            target=root/"large.pcap"
            frame=ETH+ip(17,udp(31000,31001,bytes(1400)))
            with target.open("wb") as out:
                out.write(HEADER)
                for n in range(100000): out.write(rec(frame,n))
            start=time.monotonic()
            stats=json.loads(cli("report",target,"--json"))
            assert stats["packets"]==100000
            print(f"{target.stat().st_size} bytes, 100000 frames, {time.monotonic()-start:.2f} seconds")
        print("PCAP report, DNS, DORA, GRE/PMTU, IPv6, TCP, redaction and truncated capture passed")


if __name__=="__main__":
    run()
