#!/usr/bin/env python3
"""Second measurement of the 26 Automated CIS controls, run as root on the Victim.

Read-only. Deliberately shares no code with roles/, controls/ or lib/, and avoids
the tools those scripts rely on (systemctl, dpkg-query, sysctl, sshd -T, findmnt,
apt-config, ufw, stat, modprobe). It reads files, /proc and cgroups directly, so a
parsing mistake in the main audit is not repeated here.

Usage from the Controller: ssh VICTIM 'sudo -n python3 -I -' < crosscheck_probe.py
Prints one JSON object on the last line of stdout.
"""
import argparse
import glob
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
from datetime import datetime, timezone

ROOT = ""
CONF_DIRS = ("/etc", "/run", "/usr/local/lib", "/usr/lib", "/lib")
PASS, FAIL, ERROR = "PASS", "FAIL", "ERROR"


class CheckError(Exception):
    """The value could not be measured, so neither PASS nor FAIL is justified."""


# ---------------------------------------------------------------- access helpers
def at(path):
    return ROOT + path


def read(path):
    try:
        with open(at(path), encoding="utf-8", errors="replace") as stream:
            return stream.read()
    except OSError as error:
        raise CheckError(f"Không đọc được {path}: {error.strerror}") from error


def read_optional(path):
    return read(path) if os.path.exists(at(path)) else None


def find(pattern):
    """Glob below ROOT, returning paths as the system sees them."""
    return sorted(p[len(ROOT):].replace(os.sep, "/") for p in glob.glob(at(pattern)))


def stat_of(path):
    try:
        info = os.stat(at(path))
    except OSError as error:
        raise CheckError(f"Không đọc được quyền của {path}: {error.strerror}") from error
    return info.st_mode & 0o7777, info.st_uid, info.st_gid


def run(command, env=None):
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=15, env=env,
                              stdin=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CheckError(f"Không chạy được {command[0]}: {error}") from error
    return done.returncode, done.stdout


def verdict(ok, actual):
    return (PASS if ok else FAIL), actual


# ---------------------------------------------------------------- shared readers
def installed(package):
    for stanza in read("/var/lib/dpkg/status").split("\n\n"):
        if re.search(rf"^Package: {re.escape(package)}$", stanza, re.M):
            state = re.search(r"^Status: \S+ \S+ (\S+)$", stanza, re.M)
            return bool(state) and state.group(1) == "installed"
    return False


def service_active(unit):
    """A running service owns at least one process in its cgroup."""
    base = "/sys/fs/cgroup/system.slice"
    if not os.path.isdir(at(base)):
        raise CheckError(f"Không có {base}")
    return any(read(f"{folder[len(ROOT):].replace(os.sep, '/')}/cgroup.procs").strip()
               for folder, _, files in os.walk(at(f"{base}/{unit}")) if "cgroup.procs" in files)


def service_enabled(unit):
    override = at(f"/etc/systemd/system/{unit}")
    if os.path.islink(override) and os.readlink(override) == "/dev/null":
        return False
    return any(os.path.lexists(os.path.join(folder, unit))
               for kind in ("wants", "requires")
               for folder in glob.glob(at(f"/etc/systemd/system/*.{kind}")))


def drop_ins(folder):
    """Files of a systemd-style drop-in folder in load order; earlier dirs hide later ones."""
    chosen = {}
    for base in CONF_DIRS:
        for path in find(f"{base}/{folder}/*.conf"):
            chosen.setdefault(os.path.basename(path), path)
    return [chosen[name] for name in sorted(chosen)]


def listeners():
    """Local (address, port) pairs in LISTEN state, plus remote ports of live connections."""
    listening, remote = set(), set()

    def address(text):
        raw, port = text.split(":")
        words = [int(raw[i:i + 8], 16) for i in range(0, len(raw), 8)]
        value = ipaddress.ip_address(b"".join(struct.pack("<I", word) for word in words))
        return getattr(value, "ipv4_mapped", None) or value, int(port, 16)

    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in (read_optional(path) or "").splitlines()[1:]:
            fields = line.split()
            if fields[3] == "0A":
                listening.add(address(fields[1]))
            elif fields[3] == "01":
                remote.add(address(fields[2])[1])
    return listening, remote


def access(path, limit):
    mode, uid, gid = stat_of(path)
    ok = mode & ~limit == 0 and uid == 0 and gid == 0
    return verdict(ok, f"mode={mode:04o}, uid={uid}, gid={gid}")


# ---------------------------------------------------------------- controls
def cramfs():
    files = [p for base in ("/usr/lib", "/lib") for p in find(f"{base}/modules/*/kernel/fs/cramfs/*")]
    if not files:
        return verdict(True, "không có module cramfs trên đĩa")
    loaded = any(line.split()[0] == "cramfs" for line in read("/proc/modules").splitlines() if line)
    rules = [line.split() for path in drop_ins("modprobe.d") for line in read(path).splitlines()]
    blacklisted = ["blacklist", "cramfs"] in rules
    blocked = any(r[:2] == ["install", "cramfs"] and r[2:] in (["/bin/false"], ["/bin/true"]) for r in rules)
    return verdict(not loaded and blacklisted and blocked,
                   f"đang nạp={loaded}, blacklist={blacklisted}, install bị chặn={blocked}")


def shm_noexec():
    options = None
    for line in read("/proc/self/mountinfo").splitlines():
        fields = line.split()
        if fields[4] == "/dev/shm":
            options = fields[5]
    if options is None:
        return verdict(True, "/dev/shm không phải phân vùng riêng")
    return verdict("noexec" in options.split(","), options)


def apt_settings(text):
    """Flatten apt.conf syntax: A::B "x"; and A { B "x"; };"""
    pattern = re.compile(r'"([^"]*)"|/\*.*?\*/|//[^\n]*|#[^\n]*|([{};])|([^\s{};"]+)', re.S)
    values, stack, name, value = {}, [], None, None
    for token in pattern.finditer(text):
        quoted, mark, word = token.groups()
        if token.group().startswith("#include") or re.match(r"#clear\s+APT(::Install-|\s*;)", token.group(), re.I):
            raise CheckError(f"Chỉ thị APT chưa hỗ trợ: {token.group().strip()}")
        if mark == "{":
            stack.append(name or "")
            name = value = None
        elif mark == "}":
            if stack:
                stack.pop()
            name = value = None
        elif mark == ";":
            if name is not None and value is not None:
                values["::".join([*stack, name]).lower()] = value
            name = value = None
        elif quoted is not None or word:
            item = quoted if quoted is not None else word
            if name is None and quoted is None:
                name = item
            else:
                value = item
    return values


def apt_weak_dependencies():
    values = {}
    parts = [p for p in find("/etc/apt/apt.conf.d/*") if re.fullmatch(r"[\w-]+(\.conf)?", os.path.basename(p))]
    for path in [*parts, "/etc/apt/apt.conf"]:
        values.update(apt_settings(read_optional(path) or ""))
    found = [values.get(f"apt::install-{kind}") for kind in ("recommends", "suggests")]
    return verdict(found == ["0", "0"], f"Recommends={found[0]}, Suggests={found[1]}")


def apport():
    enabled = None
    if installed("apport"):
        for line in (read_optional("/etc/default/apport") or "").splitlines():
            match = re.match(r"\s*enabled\s*=\s*(\S+)", line, re.I)
            enabled = match.group(1) if match else enabled
    handler = read("/proc/sys/kernel/core_pattern").strip()
    ok = enabled in (None, "0") and "apport" not in handler
    return verdict(ok, f"enabled={enabled}, core_pattern={handler}")


def coredump_storage():
    if not installed("systemd-coredump"):
        return verdict(True, "không cài systemd-coredump, CIS coi là đạt")
    main = next((f"{d}/systemd/coredump.conf" for d in CONF_DIRS
                 if os.path.exists(at(f"{d}/systemd/coredump.conf"))), None)
    value = source = None
    for path in ([main] if main else []) + drop_ins("systemd/coredump.conf.d"):
        section = ""
        for line in read(path).splitlines():
            header = re.match(r"\s*\[(.+)\]", line)
            section = header.group(1) if header else section
            match = re.match(r"\s*Storage\s*=\s*(\S+)", line)
            if match and section == "Coredump":
                value, source = match.group(1), path
    return verdict(value == "none", f"Storage={value} ({source or 'mặc định external'})")


def snmp():
    if not installed("snmpd"):
        return verdict(True, "không cài snmpd")
    enabled, active = service_enabled("snmpd.service"), service_active("snmpd.service")
    return verdict(not enabled and not active, f"đã cài, enabled={enabled}, active={active}")


def sysctl_zero(key):
    def check():
        running = read("/proc/sys/" + key.replace(".", "/")).strip()
        ufw = re.findall(r"^\s*IPT_SYSCTL=[\"']?([^\"'\s]+)", read_optional("/etc/default/ufw") or "", re.M)
        # Highest precedence first: ufw reapplies its own file after systemd-sysctl.
        order = [*ufw[-1:], "/etc/sysctl.conf", *reversed(drop_ins("sysctl.d"))]
        for path in order:
            stored = None
            for line in (read_optional(path) or "").splitlines():
                match = re.match(r"\s*-?\s*([^#;=\s]+)\s*=\s*([^#;\s]+)", line)
                if match and match.group(1).replace("/", ".") == key:
                    stored = match.group(2)
            if stored is not None:
                return verdict(running == "0" and stored == "0", f"đang chạy={running}, lưu={stored} ({path})")
        return verdict(False, f"đang chạy={running}, không có giá trị lưu trên đĩa")
    return check


def ufw_outgoing():
    config, defaults = read_optional("/etc/ufw/ufw.conf"), read_optional("/etc/default/ufw")
    if config is None or defaults is None:
        return verdict(False, "không có cấu hình UFW")

    def setting(text, name):
        found = re.findall(rf"^\s*{name}\s*=\s*[\"']?(\w+)", text, re.M | re.I)
        return found[-1].upper() if found else None

    enabled, policy = setting(config, "ENABLED"), setting(defaults, "DEFAULT_OUTPUT_POLICY")
    chains = {}
    for tool in ["iptables"] + (["ip6tables"] if setting(defaults, "IPV6") == "YES" else []):
        code, output = run([tool, "-S", "OUTPUT"])
        match = re.search(r"^-P OUTPUT (\w+)", output, re.M)
        if code or not match:
            raise CheckError(f"Không đọc được chính sách OUTPUT bằng {tool}")
        chains[tool] = match.group(1)
    ok = enabled == "YES" and policy in ("DROP", "REJECT") and set(chains.values()) == {"DROP"}
    kernel = ", ".join(f"{tool}={value}" for tool, value in chains.items())
    return verdict(ok, f"ENABLED={enabled}, DEFAULT_OUTPUT_POLICY={policy}, {kernel}")


def sshd_directives(path="/etc/ssh/sshd_config", depth=0):
    if depth > 16:
        raise CheckError("Include của sshd lồng quá sâu")
    for line in read(path).splitlines():
        match = re.match(r"\s*([A-Za-z]+)(?:\s+|\s*=\s*)(.+?)\s*(?:\s#.*)?$", line)
        if not match:
            continue
        name, value = match.group(1).lower(), match.group(2).strip('"')
        if name == "match":
            return
        if name == "include":
            for pattern in value.split():
                full = pattern if pattern.startswith("/") else f"/etc/ssh/{pattern}"
                for included in find(full):
                    yield from sshd_directives(included, depth + 1)
        else:
            yield name, value


def ssh_listen():
    directives = list(sshd_directives())
    ports = [int(value) for name, value in directives if name == "port"] or [22]
    wanted = set()
    for name, value in directives:
        if name != "listenaddress":
            continue
        text = value.split()[0]
        match = re.fullmatch(r"\[(.+)\](?::(\d+))?|([^:]+)(?::(\d+))?|(.+)", text)
        host = match.group(1) or match.group(3) or match.group(5)
        port = match.group(2) or match.group(4)
        try:
            address = ipaddress.ip_address(host)
        except ValueError as error:
            raise CheckError(f"ListenAddress không phải địa chỉ IP: {host}") from error
        wanted.update((address, int(p)) for p in ([port] if port else ports))
    checked = {port for _, port in wanted} | set(ports)
    actual = {pair for pair in listeners()[0] if pair[1] in checked}

    def show(pairs):
        return ",".join(sorted(f"{address}:{port}" for address, port in pairs)) or "không có"

    private = all(a.is_private and not (a.is_unspecified or a.is_loopback) for a, _ in wanted | actual)
    return verdict(bool(wanted) and wanted == actual and private,
                   f"cấu hình={show(wanted)}, đang nghe={show(actual)}")


def password_warning():
    ages = [int(v) for v in re.findall(r"^\s*PASS_WARN_AGE\s+(\d+)\b", read("/etc/login.defs"), re.M | re.I)]
    low = []
    for line in read("/etc/shadow").splitlines():
        fields = line.split(":")
        if len(fields) > 5 and re.match(r"\$.+\$", fields[1]):
            if not fields[5].isdigit() or int(fields[5]) < 7:
                low.append(fields[0])
    return verdict(bool(ages) and min(ages) >= 7 and not low,
                   f"PASS_WARN_AGE={ages or None}, tài khoản dưới 7 ngày={len(low)}")


def nologin_shell():
    entries = [line.split("#")[0].strip() for line in read("/etc/shells").splitlines()]
    found = [entry for entry in entries if "/nologin" in entry]
    return verdict(not found, f"mục nologin={found or 'không có'}")


def shell_timeout():
    """Start a clean login shell and ask Bash which TMOUT it ended up with."""
    values = []
    for path in find("/etc/*bashrc") + ["/etc/profile"] + find("/etc/profile.d/*.sh"):
        values += [int(v) for v in re.findall(r"^[^#\n]*\bTMOUT=[\"']?(\d+)", read_optional(path) or "", re.M)]
    _, output = run(["bash", "--login", "-i", "-c", "declare -p TMOUT"],
                    env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent", "TERM": "dumb"})
    match = re.search(r'^declare -(\S+) TMOUT="(\d+)"', output, re.M)
    if not match:
        return verdict(False, f"shell mới không có TMOUT, giá trị trong tệp={values or None}")
    flags, effective = match.group(1), int(match.group(2))
    ok = {"r", "x"} <= set(flags) and all(0 < v <= 900 for v in [*values, effective])
    return verdict(ok, f"shell mới: TMOUT={effective}, readonly={'r' in flags}, export={'x' in flags}")


def journald_active():
    active = service_active("systemd-journald.service")
    return verdict(active, f"có tiến trình trong cgroup={active}")


def package_present(name):
    def check():
        present = installed(name)
        return verdict(present, f"{name} đã cài={present}")
    return check


def rsyslog_service():
    enabled, active = service_enabled("rsyslog.service"), service_active("rsyslog.service")
    return verdict(enabled and active, f"enabled={enabled}, active={active}")


def rsyslog_gtls():
    actions = []
    for path in ["/etc/rsyslog.conf", *find("/etc/rsyslog.d/*.conf")]:
        text = re.sub(r'("(?:\\.|[^"\\])*")|/\*.*?\*/|#[^\n]*', lambda m: m.group(1) or "", read(path), flags=re.S)
        for body in re.findall(r'\baction\s*\(((?:"(?:\\.|[^"\\])*"|[^")])*)\)', text, re.I):
            options = {k.lower(): v for k, v in re.findall(r'([\w.]+)\s*=\s*"([^"]*)"', body)}
            if options.get("type", "").lower() == "omfwd":
                actions.append(options)
    secure = [a for a in actions if a.get("streamdriver", "").lower() == "gtls"]
    if not secure:
        return verdict(False, f"{len(actions)} đích chuyển tiếp, không đích nào dùng gtls")
    chosen, live = secure[0], listeners()[1]
    port = chosen.get("port", "514")
    linked = port.isdigit() and int(port) in live
    return verdict(True, f"đích={chosen.get('target')}:{port}, mode={chosen.get('streamdrivermode')}, "
                         f"đang có kết nối={linked}, đích không mã hóa={len(actions) - len(secure)}")


def auditd_full():
    values = {}
    for line in read("/etc/audit/auditd.conf").splitlines():
        match = re.match(r"\s*(\w+)\s*=\s*(\S+)", line)
        if match:
            values[match.group(1).lower()] = match.group(2).lower()
    full, error = values.get("disk_full_action"), values.get("disk_error_action")
    return verdict(full in ("halt", "single") and error in ("syslog", "single", "halt"),
                   f"disk_full_action={full}, disk_error_action={error}")


CHECKS = {
    "1.1.1.1": (cramfs, "/lib/modules, /proc/modules, modprobe.d"),
    "1.1.2.2.4": (shm_noexec, "/proc/self/mountinfo"),
    "1.2.1.2": (apt_weak_dependencies, "/etc/apt/apt.conf.d"),
    "1.2.1.4": (lambda: access("/etc/apt/trusted.gpg.d", 0o755), "os.stat"),
    "1.5.7": (apport, "dpkg/status, /etc/default/apport, core_pattern"),
    "1.5.12": (coredump_storage, "dpkg/status, coredump.conf.d"),
    "1.6.8": (lambda: access("/etc/issue.net", 0o644), "os.stat"),
    "2.1.18": (snmp, "dpkg/status, cgroup"),
    "3.3.1.1": (sysctl_zero("net.ipv4.ip_forward"), "/proc/sys, sysctl.d"),
    "3.3.1.2": (sysctl_zero("net.ipv4.conf.all.forwarding"), "/proc/sys, sysctl.d"),
    "3.3.1.3": (sysctl_zero("net.ipv4.conf.default.forwarding"), "/proc/sys, sysctl.d"),
    "3.3.1.8": (sysctl_zero("net.ipv4.conf.all.accept_redirects"), "/proc/sys, sysctl.d"),
    "4.1.4": (ufw_outgoing, "/etc/default/ufw, chuỗi OUTPUT trong nhân"),
    "5.1.24": (ssh_listen, "sshd_config, /proc/net/tcp"),
    "5.4.1.3": (password_warning, "/etc/login.defs, /etc/shadow"),
    "5.4.3.1": (nologin_shell, "/etc/shells"),
    "5.4.3.2": (shell_timeout, "mở một login shell mới"),
    "6.1.1.1.1": (journald_active, "cgroup"),
    "6.1.2.1": (package_present("rsyslog"), "dpkg/status"),
    "6.1.2.2": (rsyslog_service, "liên kết .wants, cgroup"),
    "6.1.2.8": (package_present("rsyslog-gnutls"), "dpkg/status"),
    "6.1.2.9": (rsyslog_gtls, "action() trong rsyslog.d, /proc/net/tcp"),
    "6.2.2.3": (auditd_full, "/etc/audit/auditd.conf"),
    "7.1.1": (lambda: access("/etc/passwd", 0o644), "os.stat"),
    "7.1.2": (lambda: access("/etc/passwd-", 0o644), "os.stat"),
    "7.1.3": (lambda: access("/etc/group", 0o644), "os.stat"),
}


def probe():
    results = []
    for rule_id, (check, source) in CHECKS.items():
        try:
            status, actual = check()
        except CheckError as error:
            status, actual = ERROR, str(error)
        except Exception as error:  # one broken check must not hide the other 25
            status, actual = ERROR, f"{type(error).__name__}: {error}"
        results.append({"id": rule_id, "status": status, "actual": actual, "source": source})
    return {"kind": "cis-crosscheck-probe", "hostname": socket.gethostname(),
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"), "results": results}


def main():
    global ROOT
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default="", help="read files below this folder instead of / (tests)")
    ROOT = parser.parse_args().root.rstrip("/\\")
    if not ROOT and (not hasattr(os, "geteuid") or os.geteuid() != 0):
        sys.exit("Cần chạy bằng root trên Victim")
    # ASCII output: the remote locale may not be UTF-8.
    print(json.dumps(probe()))


if __name__ == "__main__":
    main()
