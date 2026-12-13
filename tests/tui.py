"""Real PTY checks. Uses only bundled data and loopback RouterOS fixtures."""
import os
import pty
import signal
import subprocess
import tempfile
import termios
import threading
import time
from pathlib import Path
from session import Router
from pcap import BINARY, ETH, HEADER, ip, rec, tcp, udp


def wait_for(check, seconds=8):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if check():
            return
        time.sleep(.04)
    raise AssertionError("condition timed out: " + repr(check))


class Screen:
    def __init__(self, env, *args):
        self.master, self.slave = pty.openpty()
        termios.tcsetwinsize(self.slave, (40, 120))
        self.attrs = termios.tcgetattr(self.slave)
        self.data = bytearray()
        self.proc = subprocess.Popen([BINARY, "tui", *args], env=env, stdin=self.slave,
                                     stdout=self.slave, stderr=self.slave)
        threading.Thread(target=self.read, daemon=True).start()
        wait_for(lambda: b"MTCAP" in self.data)

    def read(self):
        try:
            while block := os.read(self.master, 65536):
                self.data.extend(block)
        except OSError:
            pass

    def keys(self, text):
        os.write(self.master, text.encode())
        time.sleep(.18)

    def exit(self):
        try:
            assert self.proc.wait(timeout=12) == 0
            assert termios.tcgetattr(self.slave) == self.attrs
            wait_for(lambda: b"\x1b[?1049l" in self.data)
        finally:
            os.close(self.slave)
            os.close(self.master)


def offline(root, env):
    ui = Screen(env, "--demo")
    wait_for(lambda: b"DHCP" in ui.data)
    ui.keys("\x10home\r")
    ui.keys("\x0f")
    ui.keys("v")
    termios.tcsetwinsize(ui.slave, (24, 80))
    ui.proc.send_signal(signal.SIGWINCH)
    ui.keys("q")
    ui.exit()
    assert not (root / ".config").exists()
    lab = Path(__file__).resolve().parents[1] / "docs/examples/lab.pcap"
    ui = Screen(env, "--pcap", lab)
    wait_for(lambda: b"ICMPv6" in ui.data)
    ui.keys("fdns\r")
    wait_for(lambda: b"eth:ethertype:ip:udp:dns" in ui.data)
    ui.keys("v")
    wait_for(lambda: b"0000 " in ui.data)
    ui.keys(":doctor\r")
    wait_for(lambda: b"Discover" in ui.data and b"frames" in ui.data)
    ui.keys("\x03")
    ui.exit()
    ui = Screen(env, "--demo")
    ui.proc.terminate()
    ui.exit()


def capture(root, env):
    with Router() as a, Router() as b:
        for r in (a, b):
            threading.Thread(target=r.serve_forever, daemon=True).start()
            r.table["/interface/print"] = [{"name": "ether1", "running": "true"}]
        orig = a.settings.copy()
        cfg = root / ".config/mtcap/config.toml"
        cfg.write_text("".join(
            f'[[device]]\nname="{name}"\nsource="127.0.0.{src}"\nhost="127.0.0.1"\n'
            f'user="fixture"\nport={r.server_address[1]}\nallow_plain_api=true\n'
            for name, src, r in [("a", 2, a), ("b", 3, b), ("nat", 2, b)]))
        for i in (2, 3):
            inner = tcp(i, 9, 24, b"test")
            outer = ETH + ip(17, udp(32100, 37008, b"\x01\x00\x00\x01\x01" + inner))
            (root / str(i)).write_bytes(HEADER + rec(outer, i))
        dump = root / "dumpcap"
        dump.write_text("""#!/usr/bin/env python3
import pathlib, sys, time, os
addr = sys.argv[sys.argv.index('-f') + 1].split()[2]
data = (pathlib.Path(__file__).parent / addr.split('.')[-1]).read_bytes()
os.write(1, data[:24])
time.sleep(.55)
for _ in range(200):
    os.write(1, data[24:])
    time.sleep(.08)
time.sleep(60)
""")
        dump.chmod(0o700)
        secret = root / "secret-tool"
        secret.write_text("#!/bin/sh\necho test-fixture\n")
        secret.chmod(0o700)
        ui = Screen(env, "a")
        try:
            wait_for(lambda: b"ether1" in ui.data)
            ui.keys(":flows\r")
            wait_for(lambda: b"203.0.113.1" in ui.data)
            ui.keys(":routes\r")
            wait_for(lambda: b"10.1.1.1" in ui.data)
            assert not a.mutations
            ui.keys(":packets\r2j\rc\r")
            wait_for(lambda: a.settings["running"] == "true")
            assert a.started_on == "ether1"
            wait_for(lambda: b"TCP" in ui.data)
            ui.keys(" ")
            f = next((root / "captures").glob("a-*.pcap"))
            before = f.stat().st_size
            wait_for(lambda: f.stat().st_size > before)
            ui.keys(":use nat\rc\r")
            wait_for(lambda: b"TZSP" in ui.data)
            assert not b.mutations
            ui.keys(":use b\rc\r")
            wait_for(lambda: b.settings["running"] == "true")
            wait_for(lambda: any(p.stat().st_size > 24 for p in (root / "captures").glob("b-*.pcap")))
            ui.keys("\x17keep\r")
            assert b.guard and a.guard
            ui.keys(":use a\rs")
            wait_for(lambda: a.guard is None)
            assert a.settings == orig and b.guard
            ui.keys("qyes\r")
            ui.exit()
            assert b.settings == orig and b.guard is None
            assert len(list((root / "captures").glob("*.json"))) == 2
            files = sorted((root / "captures").glob("*.pcap"))
            assert len(files) == 2
            for i, path in enumerate(files, 2):
                stream = path.read_bytes()
                record = rec(tcp(i, 9, 24, b"test"), i)
                assert stream[24:] and stream[24:] == record * ((len(stream) - 24) // len(record))
            assert "test-fixture" not in (cfg.parent / "tui.toml").read_text()
        finally:
            if ui.proc.poll() is None:
                ui.proc.terminate()
                ui.proc.wait(timeout=10)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = {**os.environ, "HOME": tmp, "PATH": tmp + ":" + os.environ["PATH"], "TERM": "xterm-256color"}
        env.pop("MTCAP_PASSWORD", None)
        offline(root, env)
        if "MTCAP_TEST_LOOPBACK" in env:
            capture(root, env)
    print("TUI PTY passed")
