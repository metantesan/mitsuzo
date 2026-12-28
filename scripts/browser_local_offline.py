#!/usr/bin/env python3
"""Actual Firefox browser test for Mitsuzo Local offline mode.

Prerequisites:
- `dx build --release` in crates/frontend
- `cargo build -p backend --features embedded-frontend`
- Firefox and geckodriver available (`--geckodriver` or PATH)

The script starts the backend on http://localhost:3030, installs the PWA and
service worker in Firefox, stops the backend, reloads from the service worker
cache, and verifies capsule creation/opening/browsing/extraction/keyring updates
work with the server gone. It also verifies static-asset precaching and that no
plaintext or credentials are stored in caches/localStorage.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path


class WebDriver:
    def __init__(self, geckodriver, port, download_dir):
        self.port = port
        self.download_dir = Path(download_dir)
        self.download_dir.mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(
            [geckodriver, "--port", str(port)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            try:
                self.request("GET", "/status")
                break
            except Exception:
                time.sleep(0.1)
        prefs = {
            "browser.download.folderList": 2,
            "browser.download.dir": str(self.download_dir),
            "browser.download.useDownloadDir": True,
            "browser.download.always_ask_before_handling_new_types": False,
            "browser.download.manager.showWhenStarting": False,
        }
        options = {
            "capabilities": {
                "alwaysMatch": {
                    "browserName": "firefox",
                    "moz:firefoxOptions": {"args": ["-headless"], "prefs": prefs},
                }
            }
        }
        response = self.request("POST", "/session", options)
        self.session = response["value"]["sessionId"]

    def request(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=data,
            method=method,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return json.load(response)
        except Exception:
            raise

    def goto(self, url):
        self.request("POST", f"/session/{self.session}/url", {"url": url})

    def js(self, script, *args):
        response = self.request(
            "POST",
            f"/session/{self.session}/execute/sync",
            {"script": script, "args": list(args)},
        )
        return response.get("value")

    def async_js(self, script, *args):
        response = self.request(
            "POST",
            f"/session/{self.session}/execute/async",
            {"script": script, "args": list(args)},
        )
        return response.get("value")

    def element(self, css):
        response = self.request(
            "POST",
            f"/session/{self.session}/element",
            {"using": "css selector", "value": css},
        )
        return response["value"]["element-6066-11e4-a52e-4f735466cecf"]

    def click(self, css):
        element = self.element(css)
        self.request("POST", f"/session/{self.session}/element/{element}/click", {})

    def fill(self, css, text):
        element = self.element(css)
        self.request("POST", f"/session/{self.session}/element/{element}/clear", {})
        self.request(
            "POST",
            f"/session/{self.session}/element/{element}/value",
            {"text": text, "value": list(text)},
        )

    def body(self):
        return self.js("return document.body.innerText")

    def wait(self, script, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if self.js(script):
                    return True
            except Exception:
                pass
            time.sleep(0.1)
        return False

    def close(self):
        try:
            self.request("DELETE", f"/session/{self.session}")
        finally:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()


def wait_download(directory, before, predicate, timeout=30):
    deadline = time.time() + timeout
    stable = {}
    while time.time() < deadline:
        for path in directory.iterdir():
            if not path.is_file() or path.name in before or path.name.endswith(".part"):
                continue
            if not predicate(path):
                continue
            size = path.stat().st_size
            previous = stable.get(path.name)
            if previous == size and size > 0:
                return path
            stable[path.name] = size
        time.sleep(0.1)
    raise RuntimeError(f"download timeout: {[p.name for p in directory.iterdir()]}")


def opfs_read(webdriver, name):
    return webdriver.async_js(
        """const cb=arguments[arguments.length-1]; (async()=>{
            const root=await navigator.storage.getDirectory();
            const dir=await root.getDirectoryHandle('mitsuzo-local-capsules-v1');
            const h=await dir.getFileHandle(arguments[0]);
            const f=await h.getFile();
            const b=new Uint8Array(await f.arrayBuffer());
            cb(Array.from(b));
        })().catch(e=>cb({err:String(e)}));""",
        name,
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--backend",
        default=str(Path(__file__).resolve().parent.parent / "target/debug/backend"),
    )
    parser.add_argument("--geckodriver", default="geckodriver")
    parser.add_argument("--port", type=int, default=4449)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parent.parent
    temp = Path(tempfile.mkdtemp(prefix="mitsuzo-local-browser-"))
    data_dir = temp / "data"
    downloads = temp / "downloads"
    data_dir.mkdir()
    downloads.mkdir()
    env = os.environ.copy()
    env["PORT"] = "3030"
    server = subprocess.Popen(
        [args.backend],
        cwd=str(data_dir),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    webdriver = None
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen("http://localhost:3030/", timeout=1)
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("backend did not start on localhost:3030")
        webdriver = WebDriver(args.geckodriver, args.port, downloads)
        # Verify real chunk-level progress during home paste creation.
        large = temp / "large.bin"
        large.write_bytes(os.urandom(17 * 1024 * 1024))
        webdriver.goto("http://localhost:3030/")
        assert webdriver.wait("return !!document.querySelector('#file-upload')", 30)
        webdriver.js(
            "document.querySelector('#file-upload').style.display='block';"
        )
        element = webdriver.element("#file-upload")
        webdriver.request(
            "POST",
            f"/session/{webdriver.session}/element/{element}/value",
            {"text": str(large), "value": list(str(large))},
        )
        assert webdriver.wait(
            "return document.body.innerText.includes('1 files')", 10
        )
        webdriver.fill(
            'input[placeholder="Enter a password for encryption"]', "progress-pass"
        )
        webdriver.js(
            """window.__progressLog=[];
            const snap=()=>{
              const prog=document.querySelector('[role=status]');
              const bar=document.querySelector('[aria-label="Current paste step progress"]');
              if(!prog) return;
              const text=prog.querySelector('div div')?.textContent?.trim() || prog.textContent.trim().slice(0,160);
              const now=bar?bar.getAttribute('aria-valuenow'):null;
              const width=bar?.firstElementChild?.style?.width || null;
              const log=window.__progressLog;
              const last=log[log.length-1];
              if(!last || last.text!==text || last.now!==now || last.width!==width)
                log.push({text,now,width});
            };
            window.__progressObserver=new MutationObserver(snap);
            window.__progressObserver.observe(document.body,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:['style','aria-valuenow']});"""
        )
        webdriver.js(
            "const b=[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Create Paste'); b.click();"
        )
        assert webdriver.wait(
            "return document.body.innerText.includes('Paste created!')", 120
        ), webdriver.body()[-800:]
        progress_log = webdriver.js(
            "window.__progressObserver.disconnect(); return window.__progressLog"
        )
        progress_texts = [entry["text"] for entry in progress_log]
        assert any("Processing and compressing" in t for t in progress_texts), progress_texts[:5]
        encrypted_entries = [t for t in progress_texts if "Encrypting chunk " in t]
        assert encrypted_entries, progress_texts
        encrypted_chunks = set()
        for text in encrypted_entries:
            match = re.search(r"chunk (\d+)/(\d+)", text)
            if match:
                encrypted_chunks.add(int(match.group(1)))
        assert len(encrypted_chunks) >= 4, encrypted_chunks
        uploading_entries = [
            entry for entry in progress_log if "Uploading chunk " in entry["text"]
        ]
        assert uploading_entries, progress_texts
        upload_chunks = set()
        for entry in uploading_entries:
            match = re.search(r"Uploading chunk (\d+)/(\d+)", entry["text"])
            if match:
                upload_chunks.add((int(match.group(1)), int(match.group(2))))
        assert (1, 2) in upload_chunks and (2, 2) in upload_chunks, upload_chunks
        upload_bar_values = [
            float(entry["now"])
            for entry in uploading_entries
            if entry["now"] not in (None, "")
        ]
        assert upload_bar_values and max(upload_bar_values) > min(upload_bar_values)
        assert all(entry["width"] for entry in uploading_entries)
        webdriver.goto("http://localhost:3030/local")
        assert webdriver.wait(
            "return document.body.innerText.includes('Mitsuzo Local')", 30
        ), webdriver.body()[:400]
        assert webdriver.wait(
            "return document.querySelector('#offline-readiness')?.getAttribute('data-ready')==='true'",
            20,
        ), webdriver.body()[:400]
        cache_urls = webdriver.async_js(
            """const cb=arguments[arguments.length-1];
            caches.keys().then(async keys=>{
              const out={};
              for(const key of keys){const cache=await caches.open(key); out[key]=(await cache.keys()).map(r=>r.url);}
              cb(out);
            });"""
        )
        all_urls = [url for urls in cache_urls.values() for url in urls]
        for suffix in (".js", ".wasm", ".css"):
            assert any(url.endswith(suffix) for url in all_urls), all_urls
        assert any("/icons/" in url for url in all_urls)
        assert not any("/api/" in url or "__mitsuzo_local_capsule__" in url for url in all_urls)

        entries = [
            ["offline-root/top.txt", "top content\n"],
            ["offline-root/sub/深い/日本語.txt", "deep content\n"],
            ["offline-root/sub/empty.txt", ""],
        ]
        webdriver.js(
            f"""const files={json.dumps(entries)};
            const dt=new DataTransfer();
            for(const [path,text] of files){{
              const name=path.split('/').pop();
              const f=new File([text],name,{{type:'text/plain'}});
              Object.defineProperty(f,'webkitRelativePath',{{value:path}});
              dt.items.add(f);
            }}
            const input=document.getElementById('local-folder-upload');
            input.style.display='block';
            input.files=dt.files;
            input.dispatchEvent(new Event('change',{{bubbles:true}}));"""
        )
        assert webdriver.wait(
            "return document.body.innerText.includes('3 files')", 10
        ), webdriver.body()[:500]
        webdriver.fill("#local-slot-password", "offline-pass")
        webdriver.fill("#local-slot-confirm", "offline-pass")
        webdriver.click("#local-add-password-protection")
        assert webdriver.wait(
            "return document.body.innerText.includes('Password slot')", 5
        )
        webdriver.click("#local-create-capsule")
        assert webdriver.wait(
            "return document.querySelectorAll('[id^=entry-]').length===1", 40
        ), webdriver.body()[-800:]
        capsule_id = webdriver.js(
            "return document.querySelector('[id^=entry-]').id.replace('entry-','')"
        )
        payload_before = opfs_read(webdriver, f"{capsule_id}.payload")
        assert "local" not in json.dumps(payload_before[:16])
        stored = b"".join(bytes(v) for v in payload_before if isinstance(v, int))
        assert b"deep content" not in stored and b"offline-pass" not in stored

        # Stop the backend; all subsequent operations must be offline.
        server.send_signal(signal.SIGTERM)
        server.wait(timeout=10)
        webdriver.goto("http://localhost:3030/local")
        assert webdriver.wait(
            "return document.body.innerText.includes('Mitsuzo Local')", 30
        ), webdriver.body()[:400]
        assert webdriver.wait(
            "return document.querySelector('#offline-readiness')?.getAttribute('data-ready')==='true'",
            20,
        )

        # Create a new text capsule offline.
        webdriver.fill("#local-content", "offline created plaintext\n")
        webdriver.fill("#local-slot-password", "offline-pass2")
        webdriver.fill("#local-slot-confirm", "offline-pass2")
        webdriver.click("#local-add-password-protection")
        assert webdriver.wait(
            "return document.body.innerText.includes('Password slot')", 5
        )
        webdriver.click("#local-create-capsule")
        assert webdriver.wait(
            "return document.querySelectorAll('[id^=entry-]').length===2", 40
        ), webdriver.body()[-800:]

        # Open the folder capsule offline, browse, extract a nested Unicode file.
        webdriver.click(f"#entry-{capsule_id} button")
        webdriver.fill("#local-open-password", "offline-pass")
        webdriver.click("#local-open-capsule")
        assert webdriver.wait(
            "return document.body.innerText.includes('Capsule contents')", 15
        ), webdriver.body()[-800:]
        body = webdriver.body()
        assert "offline-root/top.txt" in body
        assert "offline-root/sub/深い/日本語.txt" in body
        assert "offline-root/sub/empty.txt" in body
        before = {p.name for p in downloads.iterdir()}
        assert webdriver.js(
            "const rows=[...document.querySelectorAll('div')].filter(d=>d.textContent.includes('日本語.txt'));"
            "const row=rows[rows.length-1]; const b=row.querySelector('button');"
            "if(b){b.click();return true} return false;"
        )
        downloaded = wait_download(
            downloads, before, lambda p: "日本語" in p.name, 30
        )
        assert downloaded.read_text() == "deep content\n"
        before = {p.name for p in downloads.iterdir()}
        assert webdriver.js(
            "const b=[...document.querySelectorAll('button')].find(b=>b.textContent.includes('Download bundle'));"
            "if(b){b.click();return true} return false;"
        )
        tar_path = wait_download(downloads, before, lambda p: p.name.endswith(".tar"), 30)
        with tarfile.open(tar_path) as archive:
            names = archive.getnames()
            assert names == [
                "offline-root/top.txt",
                "offline-root/sub/深い/日本語.txt",
                "offline-root/sub/empty.txt",
            ], names
            assert archive.extractfile("offline-root/sub/深い/日本語.txt").read() == b"deep content\n"

        # Keyring update offline: add a new password slot, remove the old one;
        # payload bytes remain identical and the capsule reopens with the new password.
        webdriver.fill("#local-new-password", "offline-new-pass")
        webdriver.fill("#local-new-password-confirm", "offline-new-pass")
        webdriver.click("#local-keyring-add-password")
        assert webdriver.wait(
            "return [...document.querySelectorAll('button')].filter(b=>b.textContent.trim()==='Remove').length>=2",
            10,
        ), webdriver.body()[-800:]
        webdriver.js(
            "[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Remove').click()"
        )
        assert webdriver.wait(
            "return [...document.querySelectorAll('button')].filter(b=>b.textContent.trim()==='Remove').length===1",
            10,
        ), webdriver.body()[-800:]
        payload_after = opfs_read(webdriver, f"{capsule_id}.payload")
        assert payload_after == payload_before
        webdriver.click(f"#entry-{capsule_id} button")
        webdriver.fill("#local-open-password", "offline-pass")
        webdriver.click("#local-open-capsule")
        assert webdriver.wait(
            "return document.body.innerText.includes('did not unlock') || document.body.innerText.includes('Wrong credentials')",
            10,
        ), webdriver.body()[-500:]
        webdriver.fill("#local-open-password", "offline-new-pass")
        webdriver.click("#local-open-capsule")
        assert webdriver.wait(
            "return document.body.innerText.includes('Capsule contents')", 15
        )

        # Offline recipient public key import for local selection.
        webdriver.js(
            "const e=document.querySelector('#recipient-key-upload'); e.style.display='block';"
        )
        element = webdriver.element("#recipient-key-upload")
        recipient = str(repo / "crates/capsule/tests/fixtures/recipient-public-key.json")
        webdriver.request(
            "POST",
            f"/session/{webdriver.session}/element/{element}/value",
            {"text": recipient, "value": list(recipient)},
        )
        assert webdriver.wait(
            "return [...document.querySelectorAll('select option')].some(o=>o.textContent.includes('Local Test Recipient'))",
            10,
        )
        ls = webdriver.js("return JSON.stringify(Object.assign({}, localStorage))")
        assert "offline-pass" not in ls and "offline created plaintext" not in ls
        print("browser local offline test passed")
    finally:
        if webdriver is not None:
            webdriver.close()
        if server.poll() is None:
            server.terminate()
        shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"browser local offline test failed: {error}", file=sys.stderr)
        raise
