"""Run mtcap through its normal CLI against two loopback API fixtures and a TZSP stream."""
import json
import os
import pty
from pathlib import Path
import shutil
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pcap import BINARY, ETH, HEADER, ip, rec, tcp, udp


def sentence(words):
    data = bytearray()
    for word in words:
        encoded = word.encode()
        n = len(encoded)
        data += bytes([n]) if n < 128 else struct.pack("!H", n | 0x8000)
        data += encoded
    return data + b"\0"


class Router(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1",0), Handler)
        self.settings = {"running":"false","streaming-enabled":"no","streaming-server":"0.0.0.0:37008",
                         "filter-interface":"","filter-port":"","only-headers":"no","filter-stream":"no"}
        self.guard = None
        self.fail_arm = self.disconnect = False
        self.cpu = 10
        self.mutations = []
        self.unsupported = set()
        self.table = {
            "/ip/firewall/connection/print":[{"src-address":"192.0.2.1:1234","dst-address":"203.0.113.1:443","reply-src-address":"203.0.113.1:443","reply-dst-address":"198.51.100.1:1234","connection-mark":"wan","srcnat":"true","fasttrack":"true"}],
            "/ip/firewall/mangle/print":[{"action":"mark-routing","connection-mark":"wan","new-routing-mark":t} for t in ["blue","red"]],
            "/ip/route/print":[{"active":"true","dst-address":"0.0.0.0/0","routing-table":"blue","distance":"1","gateway":g,"immediate-gw":g+"%ether1","ecmp":"true"} for g in ["10.1.1.1","10.2.1.1"]],
            "/ip/vrf/print":[{"name":"blue","interfaces":"ether1"}],
            "/routing/rule/print":[{"action":"lookup","table":"blue"}],
        }

    def dispatch(self, words):
        path=words[0]
        if path in self.unsupported:
            raise ValueError("no such command")
        attrs=dict(w[1:].split("=",1) for w in words[1:] if w.startswith("="))
        if path=="/system/resource/print": return [{"cpu-load":str(self.cpu)}]
        if path=="/tool/sniffer/print": return [self.settings.copy()]
        if path=="/system/scheduler/print": return [self.guard.copy()] if self.guard else []
        if path.startswith("/system/scheduler/"):
            if path.endswith("/add"):
                if self.fail_arm or self.guard: raise ValueError("scheduler unavailable")
                self.guard={**attrs,".id":"*F","disabled":"false"}
            elif path.endswith("/remove"): self.guard=None
            else: self.guard.update(attrs)
        if path.startswith("/tool/sniffer/"):
            self.mutations.append(path)
            if path.endswith("/set"): self.settings.update(attrs)
            elif path.endswith("/start"):
                self.started_on = self.settings["filter-interface"]
                self.settings["running"]="true"
                if self.disconnect:
                    self.disconnect=False
                    raise ConnectionAbortedError()
            elif path.endswith("/stop"): self.settings["running"]="false"
        return self.table.get(path,[])


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            while True:
                words=[]
                while True:
                    first=self.rfile.read(1)
                    if not first:return
                    n=first[0]
                    if n==0:break
                    if n>=128: n=((n&63)<<8)|self.rfile.read(1)[0]
                    words.append(self.rfile.read(n).decode())
                try:
                    for row in self.server.dispatch(words):
                        self.wfile.write(sentence(["!re"]+[f"={k}={v}" for k,v in row.items()]))
                except ValueError as e:self.wfile.write(sentence(["!trap","=message="+str(e)]))
                self.wfile.write(sentence(["!done"]))
        except (ConnectionError, OSError):return


def run():
    with tempfile.TemporaryDirectory() as tmp, Router() as a, Router() as b:
        for router in (a,b): threading.Thread(target=router.serve_forever,daemon=True).start()
        root=Path(tmp)
        cfg=root/".config/mtcap";cfg.mkdir(parents=True)
        profiles=[f'[[device]]\nname="{name}"\nsource="127.0.0.{index+2}"\nhost="127.0.0.1"\nuser="fixture"\nport={r.server_address[1]}\nallow_plain_api=true\n' for index,(name,r) in enumerate([("a",a),("b",b)])]
        (cfg/"config.toml").write_text("".join(profiles))
        inner=tcp(2,9,24,b"test")
        outer=ETH+ip(17,udp(32100,37008,b"\x01\x00\x00\x01\x01"+inner))
        (root/"outer").write_bytes(HEADER+b"".join(rec(outer,n) for n in range(4)))
        dump=root/"dumpcap"
        dump.write_text("#!/usr/bin/env python3\nimport os,time,pathlib\ntime.sleep(.55)\nos.write(1,(pathlib.Path(__file__).parent/'outer').read_bytes())\ntime.sleep(60)\n")
        dump.chmod(0o700)
        env={**os.environ,"HOME":tmp,"PATH":tmp+":"+os.environ["PATH"],"MTCAP_PASSWORD":"temporary-fixture"}
        def cli(*args, expected=0, stderr=False):
            p=subprocess.run([BINARY,*args],env=env,capture_output=True,text=True,timeout=40)
            assert p.returncode==expected,(args,p.stderr,p.stdout[-1000:])
            if "--override-cpu" in args: assert "CPU stays above" in p.stderr,p.stderr
            return p.stderr if stderr else p.stdout
        # Keep fzf out of PATH so the numbered picker reads from the PTY.
        (root / "python3").symlink_to(sys.executable)
        (root / "ip").symlink_to(shutil.which("ip"))

        def interactive(args, keys):
            master, slave = pty.openpty()
            try:
                with subprocess.Popen([BINARY, *args], stdin=slave, stderr=slave, stdout=subprocess.PIPE,
                                      text=True, env={**env, "PATH": tmp}) as menu:
                    os.write(master, keys)
                    output, _ = menu.communicate(timeout=15)
                    os.set_blocking(master, False)
                    assert menu.returncode == 0, (args, os.read(master, 8192))
                    return output
            finally:
                os.close(slave)
                os.close(master)

        capture=["a","dns","--no-view","-t","1"]
        initial=a.settings.copy()
        # Missing and empty names must not shift a selection to another port or all ports.
        a.table["/interface/print"] = [{"type": "ether"}, {"name": "ether1"},
                                      {"name": ""}, {"name": "ether2"}]
        for keys, expected in [(b"ether1\n\n", "ether1"), (b"ether2\n\n", "ether2"), (b"1\n", "")]:
            interactive([*capture, "-i", "?", "-w", root / f"pick-{expected}.pcap"], keys)
            assert a.started_on == expected, (expected, a.started_on)
            assert a.settings == initial and a.guard is None
        a.mutations.clear()
        a.fail_arm=True
        cli(*capture,expected=1)
        assert a.mutations==[] and a.guard is None
        a.fail_arm=False;a.cpu=99
        cli(*capture,expected=1)
        assert a.mutations==[]
        cli("a","dns","--no-view","--override-cpu","-t","35",expected=1)
        assert a.settings==initial and a.guard is None and "/tool/sniffer/start" in a.mutations
        a.cpu=10;a.disconnect=True
        cli(*capture,expected=1)
        assert a.settings==initial and a.guard is None
        a.guard={"name":"mtcap-watchdog",".id":"*A","on-event":"other","comment":"4"}
        cli(*capture,"--takeover",expected=1)
        assert a.guard["on-event"]=="other"
        a.guard=None
        target=root/"rotate.pcap"
        cli(*capture,"--rotate-bytes","120","-w",target)
        segments=list(root.glob("rotate*.pcap"))
        assert len(segments)==4 and a.settings==initial
        for path in segments:
            assert path.stat().st_mode & 0o777==0o600
            meta=path.with_suffix(".json")
            assert meta.stat().st_mode & 0o777==0o600 and json.loads(meta.read_bytes())["packets"]==1
        segment_report = json.loads(cli("report", target, "--json"))
        assert segment_report["quality_scope"] == "session"
        assert segment_report["capture_quality"]["accepted"] == 4
        assert segment_report["capture_quality"]["unfinished_datagrams"] == 0
        assert segment_report["packets"] == 1 and segment_report["capture_incomplete"] is False
        assert (root/".local/state/mtcap").stat().st_mode & 0o777==0o700
        cli(*capture,"--max-rate","1","-w",root/"rate.pcap",expected=1)
        assert a.settings==initial and a.guard is None
        unchanged=target.read_bytes()
        cli(*capture,"-w",target,expected=1)
        assert target.read_bytes()==unchanged
        flows=json.loads(cli("flows","a","--json"))
        assert flows["flows"][0]["inferred_table_candidates"]==["blue","red"]
        assert len(flows["candidate_routes_by_destination"]["203.0.113.1"])==2 and flows["vrf"]
        assert len(json.loads(cli("flows","a","--ip","198.51.100.1","--json"))["flows"]) == 1
        v6_conn = {"src-address":"2001:db8::1","dst-address":"2001:db8::2","reply-src-address":"2001:db8::3","reply-src-port":"8443"}
        a.table["/ipv6/firewall/connection/print"] = [v6_conn]
        a.table["/ipv6/route/print"] = [
            {"active":"true","dst-address":dst,"immediate-gw":"fe80::1%ether1","gateway":"2001:db8::42","distance":"1"}
            for dst in ["2001:db8::/64","2001:db8::3"]]
        translated = json.loads(cli("flows","a","--port","8443","--json"))
        assert translated["flows"][0]["observed"] == v6_conn
        assert [r["dst-address"] for r in translated["candidate_routes_by_destination"]["2001:db8::3"]] == ["2001:db8::3"]
        a.table["/interface/bridge/print"]=[{"name":"br","vlan-filtering":"true"}]
        a.table["/interface/bridge/port/print"]=[{"bridge":"br","interface":"ether1","pvid":"30"}]
        a.table["/interface/bridge/vlan/print"]=[{"bridge":"br","vlan-ids":"10-20","current-untagged":"ether1"}]
        assert "PVID 30" in json.loads(cli("l2","a","--json"))["inferred"][0]
        a.table["/interface/bridge/port/print"][0]["pvid"]="20"
        assert not json.loads(cli("l2","a","--json"))["inferred"]
        membership = a.table["/interface/bridge/vlan/print"][0]
        membership.update({"untagged":"ether1","current-untagged":""})
        assert json.loads(cli("l2","a","--json"))["inferred"]
        membership.update({"current-untagged":"ether1","disabled":"true"})
        assert json.loads(cli("l2","a","--json"))["inferred"]
        vlan_menu = "/interface/bridge/vlan/print"
        a.table[vlan_menu] = []
        assert json.loads(cli("l2","a","--json"))["inferred"]
        a.unsupported.add(vlan_menu)
        unavailable = json.loads(cli("l2","a","--json"))
        assert not unavailable["inferred"] and any(vlan_menu in item for item in unavailable["unknown"])
        a.unsupported.update(["/routing/rule/print", "/ip/vrf/print"])
        a.table["/ip/route/rule/print"] = [{"table":"legacy","action":"lookup"}]
        a.table["/ip/route/vrf/print"] = [{"routing-mark":"legacy","interfaces":"ether2"}]
        legacy = json.loads(cli("flows","a","--json"))
        assert legacy["ros6_rules"] == a.table["/ip/route/rule/print"] and legacy["vrf"] == a.table["/ip/route/vrf/print"]
        a.table["/ip/route/print"] = [{".id":"*B","disabled":"false","dst-address":"192.0.2.0/24"}]
        assert "route *B disabled=false → true" in cli("a","route","off","*B",stderr=True)
        # Exercise the fallback picker and its child CLI with the same fixture device.
        assert "candidate_routes_by_destination" in interactive(["tui", "--legacy"], b"flows\n\n1\nquit\n\n")
        merged=Path(cli("multi","dns","a","b","-t","1").strip())
        meta=json.loads(merged.with_suffix(".json").read_bytes())
        assert len({p["session"] for p in meta["points"]})==2
        report=json.loads(cli("report",merged,"--json"))
        assert report["packets"]==8 and report["capture_incomplete"] is False
        ids=subprocess.check_output(["tshark","-r",str(merged),"-T","fields","-e","frame.interface_name"],text=True)
        assert set(ids.splitlines())=={"a","b"}
        assert json.loads(cli("correlate",merged,"--json"))["candidate_count"]>0
        cli("captures","tag",merged,"test")
        assert json.loads(cli("captures","search","test","--json"))["captures"]
        viewer = root / "wireshark"
        viewer.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$HOME/viewer-args\"\n")
        viewer.chmod(0o700)
        cli("captures","open",merged)
        assert (root/"viewer-args").read_text().splitlines() == ["-r", str(merged)]
        cli("captures","prune","0","0")
        assert merged.exists()
        cli("captures","prune","0","0","--apply")
        assert not merged.exists() and not merged.with_suffix(".tags.json").exists()
        print("Watchdog arm failure, API disconnect, CPU overload, foreign owner, rotation, rights, multi-router PCAPNG, ECMP and capture browser passed")


if __name__=="__main__":
    run()
