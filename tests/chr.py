"""Exercise one disposable CHR image. Usage: python3 tests/chr.py mtcap chr.img.zip"""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

BINARY, ARCHIVE = (Path(arg).resolve() for arg in sys.argv[1:])


def run():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with zipfile.ZipFile(ARCHIVE) as archive:
            image, = [name for name in archive.namelist() if name.endswith(".img")]
            with archive.open(image) as src, (root / "disk.img").open("wb") as dst:
                import shutil
                shutil.copyfileobj(src, dst)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        folder = root / ".config/mtcap"
        folder.mkdir(parents=True)
        (folder / "config.toml").write_text(
            f'[[device]]\nname="chr"\nhost="127.0.0.1"\nuser="admin"\nport={port}\nallow_plain_api=true\n')
        # Stub only the local capture source. Scheduler, sniffer, API and recovery run on CHR.
        shim = root / "dumpcap"
        shim.write_text("#!/usr/bin/env python3\nimport os, struct, time\nos.write(1,struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,262144,1))\ntime.sleep(240)\n")
        shim.chmod(0o700)
        env = {**os.environ, "HOME": tmp, "MTCAP_PASSWORD": "", "PATH": tmp + ":" + os.environ["PATH"]}

        def cli(*args, check=True, timeout=30):
            p = subprocess.run([BINARY, *args], env=env, stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=timeout)
            if check and p.returncode:
                raise RuntimeError(f"{args}: {p.stderr}")
            return p

        with (root / "console").open("wb") as log:
            vm = subprocess.Popen(["qemu-system-x86_64", "-machine", "pc,accel=tcg", "-m", "256",
                "-drive", f"file={root}/disk.img,format=raw,if=ide", "-snapshot", "-nic",
                f"user,model=e1000,restrict=on,hostfwd=tcp:127.0.0.1:{port}-:8728", "-nographic",
                "-monitor", "none", "-no-reboot"], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            try:
                for _ in range(90):
                    if vm.poll() is not None:
                        raise RuntimeError((root / "console").read_text(errors="replace")[-2000:])
                    try:
                        if cli("chr", "run", "system", "identity", "print", check=False, timeout=3).returncode == 0:
                            break
                    except subprocess.TimeoutExpired:
                        pass
                    time.sleep(1)
                else:
                    raise RuntimeError("CHR API startup failed: " + (root / "console").read_text(errors="replace")[-1000:])
                # Atomic scheduler-name uniqueness is the cross-host exclusion primitive.
                duplicate=["chr","run","system","scheduler","add","name=mtcap-ci-lock","disabled=yes","--apply","--yes"]
                cli(*duplicate)
                assert cli(*duplicate,check=False).returncode != 0, "router accepted a duplicate scheduler name"
                cli("flows", "chr", "--json")
                cli("l2", "chr", "--json")
                cli("doctor", "chr", "--json")
                route=["chr","route","add","198.51.100.0/24","10.0.2.2","comment=mtcap-ci"]
                cli(*route)
                def routes():
                    return cli("chr","run","ip","route","print","?comment=mtcap-ci").stdout
                assert not routes().strip()
                cli(*route,"--apply","--yes","--health","127.0.0.1")
                import re
                rid=re.search(r"\.id=(\*\w+)",routes()).group(1)
                cli("chr","route","del",rid,"--apply","--yes")
                assert "disabled=true" in routes()
                cli("chr","route","on",rid,"--apply","--yes","--health","192.0.2.254",check=False)
                pending=cli("chr","run","system","scheduler","print").stdout
                assert "mtcap-undo-" in pending
                args = ["chr", "dns", "--no-view", "--override-cpu"]
                cli(*args, "-t", "1")
                def state():
                    return cli("chr","run","tool","sniffer","print").stdout
                def guard():
                    return cli("chr","run","system","scheduler","print","?name=mtcap-watchdog").stdout
                assert "running=true" not in state() and not guard().strip()
                proc = subprocess.Popen([BINARY,*args,"-t","200"],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:
                    for _ in range(30):
                        if proc.poll() is not None:
                            raise RuntimeError("capture exited before the kill scenario")
                        if "running=true" in state():
                            break
                        time.sleep(0.5)
                    else:
                        raise RuntimeError("sniffer did not start")
                    assert cli(*args, "-t", "1", check=False).returncode != 0
                    assert guard().strip()
                    proc.kill()
                    proc.wait()
                    orphan = guard()
                    assert orphan.strip()
                    for _ in range(85):
                        if "running=true" not in state():
                            break
                        time.sleep(2)
                    else:
                        raise RuntimeError("watchdog failed to stop orphaned capture")
                    assert "disabled=true" in routes()
                    cli("stop", "chr")
                    assert not guard().strip()
                    print("CHR API, watchdog, concurrent client, SIGKILL and recovery passed", flush=True)
                finally:
                    if proc.poll() is None: proc.kill()
                    proc.wait()
            finally:
                vm.terminate()
                vm.wait(timeout=15)


if __name__ == "__main__":
    run()
