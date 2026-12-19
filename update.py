"""Build a television-friendly Mihomo profile from public subscription feeds."""

import argparse
import base64
import datetime as dt
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse as url
import urllib.request as http
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml


SOURCES = {
    "NoMoreWalls": "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/snippets/nodes.meta.yml",
    "ermaozi": "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
    "ProxyPool": "https://raw.githubusercontent.com/snakem982/proxypool/main/source/clash-meta-2.yaml",
    "Zhuhai": "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml",
    "Barabama-freeclashnode": "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/freeclashnode.yaml",
    "Barabama-nodev2ray": "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/nodev2ray.yaml",
    "Pawdroid": "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
}
MAX_CANDIDATES = 150
MAX_PUBLISHED = 30
MAX_SOURCE_BYTES = 4 * 1024 * 1024
ALIVE_URL = "https://www.gstatic.com/generate_204"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=2097152"
SS_CIPHERS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}


class NoRedirect(http.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch_source(source_url):
    opener = http.build_opener(NoRedirect())
    request = http.Request(source_url, headers={"User-Agent": "Clash.Meta TVBox subscription builder"})
    with opener.open(request, timeout=25) as response:
        content = response.read(MAX_SOURCE_BYTES + 1)
    if len(content) > MAX_SOURCE_BYTES:
        raise ValueError("source exceeds size limit")
    return content.decode("utf-8-sig")


def decode_b64(value):
    value = value.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")


def parse_uri(value):
    scheme, body = value.split("://", 1)
    if scheme == "vmess":
        raw = json.loads(decode_b64(body))
        node = {
            "type": "vmess", "server": raw["add"], "port": raw["port"],
            "uuid": raw["id"], "alterId": raw.get("aid", 0),
            "cipher": raw.get("scy", "auto"), "network": raw.get("net", "tcp"),
            "tls": raw.get("tls") == "tls", "servername": raw.get("sni"),
        }
        if raw.get("type", "none") not in ("none", "", None):
            raise ValueError("unsupported VMess header")
        if node["network"] == "ws":
            node["ws-opts"] = {"path": raw.get("path") or "/", "headers": {"Host": raw.get("host")}}
        return node
    if scheme == "ss" and "@" not in body.split("#", 1)[0]:
        body = decode_b64(body.split("#", 1)[0])
    parsed = url.urlsplit(f"{scheme}://{body}")
    query = dict(url.parse_qsl(parsed.query, keep_blank_values=True))
    credentials = url.unquote(parsed.username or "")
    node = {"type": scheme, "server": parsed.hostname, "port": parsed.port}
    if scheme == "ss":
        if query.get("plugin"):
            raise ValueError("unsupported SS plugin")
        if parsed.password is not None:
            cipher, password = credentials, url.unquote(parsed.password)
        else:
            cipher, password = decode_b64(credentials).split(":", 1)
        node.update(cipher=cipher, password=password)
        return node
    if scheme not in ("vless", "trojan"):
        raise ValueError("unsupported URI protocol")
    security = query.get("security", "tls" if scheme == "trojan" else "none")
    if security not in ("tls", "reality", "none"):
        raise ValueError("unsupported transport security")
    node.update(network=query.get("type", "tcp"), tls=security in ("tls", "reality"),
                servername=query.get("sni"), **{"client-fingerprint": query.get("fp")})
    if scheme == "vless":
        if query.get("encryption", "none") != "none":
            raise ValueError("unsupported VLESS encryption")
        node.update(uuid=credentials, flow=query.get("flow"))
    else:
        node["password"] = credentials
    if security == "reality":
        node["reality-opts"] = {"public-key": query.get("pbk"), "short-id": query.get("sid", "")}
    if node["network"] == "ws":
        node["ws-opts"] = {"path": query.get("path", "/"), "headers": {"Host": query.get("host")}}
    if node["network"] == "grpc":
        node["grpc-opts"] = {"grpc-service-name": query.get("serviceName", "")}
    return node


def parse_source(content):
    # A subscription is data. Reject aliases and use safe_load without executing any tags.
    if "proxies:" in content or content.lstrip().startswith("{"):
        if any(isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken)) for token in yaml.scan(content)):
            raise ValueError("YAML aliases are not accepted")
        document = yaml.safe_load(content)
        if isinstance(document, dict) and isinstance(document.get("proxies"), list):
            return document["proxies"]
    if "://" not in content:
        content = decode_b64("".join(content.split()))
    nodes = []
    for line in content.splitlines():
        if "://" not in line:
            continue
        try:
            nodes.append(parse_uri(line.strip()))
        except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
            continue
    return nodes


def clean_string(value, max_length=256):
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ValueError("invalid text field")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("control character in field")
    return value


def public_ip(address):
    ip = ipaddress.IPv4Address(address)
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise ValueError("non-public IP")
    return str(ip)


def valid_hostname(host):
    host = clean_string(host, 253).rstrip(".").lower()
    try:
        return public_ip(host)
    except ValueError:
        pass
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", host):
        raise ValueError("invalid or local hostname")
    if host.endswith((".local", ".localhost", ".internal", ".lan", ".home", ".test", ".invalid")):
        raise ValueError("local hostname")
    return host


def pin_server(host):
    try:
        return public_ip(host)
    except ValueError:
        pass
    host = valid_hostname(host)
    addresses = sorted({entry[4][0] for entry in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)})
    if not addresses:
        raise ValueError("no IPv4 address")
    # Every A record must be public. The engine receives the chosen literal IP.
    return sorted(public_ip(address) for address in addresses)[0]


def normalize(raw, name):
    if not isinstance(raw, dict) or raw.get("dialer-proxy") or raw.get("plugin"):
        raise ValueError("unsupported proxy chaining or plugin")
    proto = raw.get("type")
    if proto not in ("ss", "vmess", "vless", "trojan"):
        raise ValueError("unsupported protocol")
    server = valid_hostname(raw.get("server"))
    port = int(raw["port"])
    if port not in (80, 443) and not 1024 <= port <= 65535:
        raise ValueError("invalid or unsupported port")
    node = {"name": name, "type": proto, "server": server, "port": port, "udp": False}
    if proto == "ss":
        if raw.get("cipher") not in SS_CIPHERS:
            raise ValueError("unsupported SS cipher")
        node.update(cipher=raw["cipher"], password=clean_string(str(raw["password"]), 1024))
    else:
        if proto in ("vmess", "vless"):
            node["uuid"] = str(uuid.UUID(raw["uuid"]))
        if proto == "vmess":
            if int(raw.get("alterId", 0)) != 0:
                raise ValueError("legacy VMess")
            cipher = raw.get("cipher", "auto")
            if cipher not in ("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"):
                raise ValueError("unsupported VMess cipher")
            node.update(alterId=0, cipher=cipher)
        if proto == "trojan":
            node["password"] = clean_string(raw["password"], 1024)
        tls = raw.get("tls") is True or proto == "trojan"
        if proto == "vless" and not tls:
            raise ValueError("unencrypted VLESS transport")
        node.update(tls=tls, **{"skip-cert-verify": False})
        if tls:
            sni = raw.get("servername") or raw.get("sni") or server
            node["sni" if proto == "trojan" else "servername"] = valid_hostname(sni)
            fingerprint = raw.get("client-fingerprint")
            if fingerprint in ("chrome", "firefox", "safari", "edge", "ios", "android", "random", "randomized"):
                node["client-fingerprint"] = fingerprint
        transport = raw.get("network") or "tcp"
        if transport not in ("tcp", "ws", "grpc"):
            raise ValueError("unsupported network transport")
        if transport != "tcp":
            node["network"] = transport
        if transport == "ws":
            opts = raw.get("ws-opts") or {}
            path = clean_string(opts.get("path") or "/", 1024)
            if not path.startswith("/") or path.startswith("//"):
                raise ValueError("invalid WS path")
            node["ws-opts"] = {"path": path}
            host = (opts.get("headers") or {}).get("Host")
            if host:
                node["ws-opts"]["headers"] = {"Host": valid_hostname(host)}
        if transport == "grpc":
            service = (raw.get("grpc-opts") or {}).get("grpc-service-name") or ""
            if service and not re.fullmatch(r"[A-Za-z0-9_.\-/]{1,256}", service):
                raise ValueError("invalid gRPC service")
            node["grpc-opts"] = {"grpc-service-name": service}
        reality = raw.get("reality-opts")
        if reality:
            if proto != "vless" or not tls:
                raise ValueError("unsupported Reality transport")
            key = reality.get("public-key")
            short_id = reality.get("short-id", "")
            if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", key):
                raise ValueError("invalid Reality key")
            if not isinstance(short_id, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", short_id):
                raise ValueError("invalid Reality short ID")
            node["reality-opts"] = {"public-key": key, "short-id": short_id}
            node.setdefault("client-fingerprint", "chrome")
        if proto == "vless" and raw.get("flow"):
            if raw["flow"] != "xtls-rprx-vision" or transport != "tcp":
                raise ValueError("unsupported VLESS flow")
            node["flow"] = raw["flow"]
    node["server"] = pin_server(server)
    return node


def collect_candidates():
    rng = random.SystemRandom()

    def read_source(item):
        name, source_url = item
        try:
            nodes = parse_source(fetch_source(source_url))
        except (OSError, ValueError, yaml.YAMLError, UnicodeError) as error:
            print(f"{name}: source unavailable ({type(error).__name__})", flush=True)
            return []
        rng.shuffle(nodes)
        result = []
        # A balanced sample keeps one large, overlapping feed from dominating the tests.
        for raw in nodes[:100]:
            try:
                result.append(normalize(raw, f"{name}-{len(result) + 1:03d}"))
            except (ValueError, TypeError, KeyError, AttributeError, OSError):
                continue
            if len(result) >= 35:
                break
        print(f"{name}: {len(nodes)} listed, {len(result)} eligible", flush=True)
        return result

    with ThreadPoolExecutor(max_workers=7) as pool:
        buckets = list(pool.map(read_source, SOURCES.items()))
    unique = []
    seen = set()
    for index in range(max(map(len, buckets), default=0)):
        for bucket in buckets:
            if index >= len(bucket):
                continue
            node = bucket[index]
            identity = json.dumps({k: v for k, v in node.items() if k != "name"}, sort_keys=True)
            if identity in seen:
                continue
            seen.add(identity)
            unique.append(node)
            if len(unique) == MAX_CANDIDATES:
                return unique
    return unique


def make_config(feed_port, output_dir):
    return {
        "print-progress": False, "concurrent": 12, "speed-concurrent": 3,
        "shuffle-test-order": True, "check-interval": 360,
        "success-limit": MAX_PUBLISHED, "timeout": 5000,
        "alive-test-url": ALIVE_URL, "speed-test-url": SPEED_URL, "min-speed": 512,
        "download-timeout": 5, "download-mb": 2, "total-speed-limit": 0,
        "rename-node": False, "media-check": False, "keep-days": 0,
        "output-dir": str(output_dir), "listen-port": "", "sub-store-port": "",
        "enable-web-ui": False, "save-method": "local", "sub-urls-retry": 1,
        "sub-urls-concurrent": 1, "sub-urls-remote": [], "ipv6": False,
        "dns": {"enable": False},
        "sub-urls": [f"http://127.0.0.1:{feed_port}/candidates.yaml"],
    }


def start_feed(candidates):
    body = yaml.safe_dump({"proxies": candidates}).encode("utf-8")

    class FeedHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/candidates.yaml":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/yaml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), FeedHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def sudo(*args):
    subprocess.run(["sudo", "-n", *map(str, args)], check=True, stdout=subprocess.DEVNULL)


def run_check(engine, candidates):
    """Run the upstream engine as a non-privileged Linux UID with a narrow egress allowlist."""
    username = "tvboxcheck"
    chain = "TVBOX_CHECK"
    sudo("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", username)
    uid = subprocess.check_output(["id", "-u", username], text=True).strip()
    gid = subprocess.check_output(["id", "-g", username], text=True).strip()
    server = start_feed(candidates)
    port = server.server_port
    rules_installed = []
    try:
        sudo("iptables", "-N", chain)
        rules_installed.append("v4chain")
        sudo("iptables", "-A", chain, "-d", "127.0.0.1", "-p", "tcp", "--dport", port, "-j", "ACCEPT")
        for address, dest_port in sorted({(node["server"], node["port"]) for node in candidates}):
            sudo("iptables", "-A", chain, "-d", public_ip(address), "-p", "tcp", "--dport", dest_port, "-j", "ACCEPT")
        sudo("iptables", "-A", chain, "-j", "REJECT")
        sudo("iptables", "-I", "OUTPUT", "1", "-m", "owner", "--uid-owner", uid, "-j", chain)
        rules_installed.append("v4jump")
        sudo("ip6tables", "-I", "OUTPUT", "1", "-m", "owner", "--uid-owner", uid, "-j", "REJECT")
        rules_installed.append("v6jump")
        with tempfile.TemporaryDirectory(prefix="tvbox-check-", dir="/tmp") as directory:
            root = Path(directory)
            root.chmod(0o755)
            working = root / "engine"
            working.mkdir()
            binary = working / "subs-check"
            shutil.copyfile(engine, binary)
            binary.chmod(0o755)
            output = working / "output"
            output.mkdir()
            config = working / "config.yaml"
            config.write_text(yaml.safe_dump(make_config(port, output), sort_keys=False), encoding="utf-8")
            sudo("chown", "-R", f"{uid}:{gid}", working)
            # Test process receives no checkout credentials or environment secrets.
            log_path = root / "engine.log"
            with log_path.open("wb") as log_file:
                process = subprocess.Popen(["sudo", "-n", "-u", username, "env", "-i",
                    "PATH=/usr/bin:/bin", f"HOME={working}", "TZ=UTC", str(binary), "-f", str(config)],
                    cwd=working, stdout=log_file, stderr=subprocess.STDOUT)
                try:
                    deadline = time.monotonic() + 480
                    while time.monotonic() < deadline:
                        if (output / "all.yaml").exists():
                            try:
                                result = yaml.safe_load((output / "all.yaml").read_text(encoding="utf-8"))
                                if result.get("proxies"):
                                    return result["proxies"]
                            except (OSError, AttributeError, yaml.YAMLError):
                                pass
                        if process.poll() is not None:
                            raise RuntimeError(f"subs-check exited with code {process.returncode}")
                        if "下次检查时间" in log_path.read_text(encoding="utf-8", errors="replace"):
                            raise RuntimeError("subs-check finished with no passing candidates")
                        time.sleep(2)
                    raise TimeoutError("subs-check did not finish within 8 minutes")
                finally:
                    if process.poll() is None:
                        subprocess.run(["sudo", "-n", "pkill", "-TERM", "-u", uid], check=False)
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        subprocess.run(["sudo", "-n", "pkill", "-KILL", "-u", uid], check=False)
                        process.wait(timeout=10)
                    finally:
                        sudo("chown", "-R", f"{os.getuid()}:{os.getgid()}", working)
                    # Keep output limited to non-sensitive status lines (no node credentials).
                    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
                        if any(marker in line for marker in ("当前版本", "订阅链接数量", "检测完成", "本轮没有", "下次检查时间")):
                            print(line[:300], flush=True)
    finally:
        server.shutdown()
        server.server_close()
        if "v6jump" in rules_installed:
            sudo("ip6tables", "-D", "OUTPUT", "-m", "owner", "--uid-owner", uid, "-j", "REJECT")
        if "v4jump" in rules_installed:
            sudo("iptables", "-D", "OUTPUT", "-m", "owner", "--uid-owner", uid, "-j", chain)
        if "v4chain" in rules_installed:
            sudo("iptables", "-F", chain)
            sudo("iptables", "-X", chain)


def select_results(candidates, checked):
    original = {node["name"]: node for node in candidates}
    passed = {}
    for result in checked:
        if not isinstance(result, dict):
            continue
        pieces = str(result.get("name", "")).split("|")
        if pieces[0] not in original:
            continue
        tags = [re.fullmatch(r"(\d+(?:\.\d+)?)(KB/s|MB/s)", part) for part in pieces[1:]]
        speed = next((float(tag[1]) * (1024 if tag[2] == "MB/s" else 1) for tag in tags if tag), 0)
        if speed < 512:
            continue
        node = dict(original[pieces[0]])
        node["name"] = f"{pieces[0]} | {speed / 1024:.1f}MB/s"
        passed[pieces[0]] = (speed, node)
    return [node for _, node in sorted(passed.values(), key=lambda item: -item[0])[:MAX_PUBLISHED]]


def make_profile(nodes):
    names = [node["name"] for node in nodes]
    return {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "warning", "ipv6": False,
        "dns": {"enable": True, "ipv6": False, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16", "fake-ip-filter": ["*.lan", "*.local", "localhost"],
                "nameserver": ["223.5.5.5", "119.29.29.29"]},
        "proxies": nodes,
        "proxy-groups": [
            {"name": "Auto", "type": "url-test", "proxies": names, "url": ALIVE_URL,
             "interval": 600, "tolerance": 100, "lazy": True},
            {"name": "YouTube", "type": "select", "proxies": ["Auto", *names]},
        ],
        "rules": [
            "DOMAIN-SUFFIX,youtube.com,YouTube", "DOMAIN-SUFFIX,youtu.be,YouTube",
            "DOMAIN-SUFFIX,googlevideo.com,YouTube", "DOMAIN-SUFFIX,ytimg.com,YouTube",
            "DOMAIN-SUFFIX,youtube-nocookie.com,YouTube", "DOMAIN-SUFFIX,ggpht.com,YouTube",
            "DOMAIN-SUFFIX,googleapis.com,YouTube", "DOMAIN-SUFFIX,gstatic.com,YouTube",
            "DOMAIN-SUFFIX,google.com,YouTube", "MATCH,DIRECT",
        ],
    }


def publish_profile(output_dir, candidates, nodes):
    if not nodes:
        raise RuntimeError("no speed-tested nodes; previous subscription stays intact")
    output_dir.mkdir(parents=True, exist_ok=True)
    profile = output_dir / "tvbox.yaml"
    temporary = profile.with_suffix(".tmp")
    temporary.write_text(yaml.safe_dump(make_profile(nodes), allow_unicode=True, sort_keys=False), encoding="utf-8")
    os.replace(temporary, profile)
    (output_dir / "status.json").write_text(json.dumps({
        "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "candidates": len(candidates), "published": len(nodes), "minimum_kib_per_second": 512,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Published {len(nodes)} of {len(candidates)} candidates", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("dist"))
    args = parser.parse_args()
    candidates = collect_candidates()
    if not candidates:
        raise RuntimeError("no eligible public candidates; previous subscription stays intact")
    print(f"Checking {len(candidates)} deduplicated candidates", flush=True)
    checked = run_check(args.engine.resolve(), candidates)
    nodes = select_results(candidates, checked)
    publish_profile(args.output, candidates, nodes)


if __name__ == "__main__":
    main()
