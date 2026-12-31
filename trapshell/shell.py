"""A shell that only pretends. Every answer is text made here or by the model; nothing an attacker types reaches the real system."""
import base64
import binascii
import fnmatch
import hashlib
import posixpath
import random
import re
import time
from urllib.parse import urlsplit

from .box import HOST, Full
from .lexer import SyntaxProblem, commands

REAL = set("apt apt-get awk dmesg dpkg file find getent git gzip journalctl less locale lsblk lsmod lsof make more mount nano nc node npm openssl perl ping psql python3 rsync sed service "
           "snap stat strings su systemctl tar tcpdump tee tr umount uniq unzip vi vim xargs zcat".split())  # installed, but without an answer of our own
SCREEN = 32 * 1024  # characters one line may print
DEPTH = 4
KERNEL = "5.15.0-107-generic"
VERSION = "#117-Ubuntu SMP Fri Apr 26 12:26:49 UTC 2024"
FILE_ERRORS = {FileNotFoundError: "No such file or directory", IsADirectoryError: "Is a directory", Full: "No space left on device"}


def stamp(t):
    return time.strftime("%b %e %H:%M" if time.time() - t < 180 * 86400 else "%b %e  %Y", time.gmtime(t)).replace("%e", f"{time.gmtime(t).tm_mday:2}")


def flags(args):
    """(letters of all short options, other arguments)"""
    return "".join(a[1:] for a in args if re.fullmatch(r"-[A-Za-z]+", a)), [a for a in args if not a.startswith("-") or a == "-"]


class Shell:
    def __init__(self, box, user="root", ip="0.0.0.0", ask=None):
        self.box, self.user, self.ip, self.ask = box, user, ip, ask
        self.home = "/root" if user == "root" else f"/home/{user}"
        if not box.exists(self.home):
            box.mkdir(self.home)
        self.cwd, self.old, self.code, self.closed, self.started = self.home, self.home, 0, False, time.time()
        self.env = {**box.env, "HOME": self.home, "USER": user, "LOGNAME": user}
        self.sources = set()  # who answered the current line: "rule", "model" or "nobody"
        self.seen = []  # the last lines and answers, so that the model stays consistent

    @property
    def prompt(self):
        where = "~" + self.cwd[len(self.home):] if self.cwd == self.home or self.cwd.startswith(self.home + "/") else self.cwd
        return f"{self.user}@{HOST}:{where}{'#' if self.user == 'root' else '$'} "

    def run(self, line):
        """(what the attacker sees, who answered)"""
        with self.box.lock:
            return self._run(line)

    def _run(self, line):
        self.sources = set()
        if line.strip():
            self.box.history.append(line)
            del self.box.history[:-500]
        out = self._line(line, 0)[:SCREEN]
        self.seen = [*self.seen, (line, out[:600])][-6:]
        return out, next((s for s in ("model", "nobody") if s in self.sources), "rule")

    def _line(self, line, depth, apart=None):
        """What the line prints; error messages go into the list `apart` when there is one."""
        if depth > DEPTH:
            return "-bash: fork: retry: Resource temporarily unavailable\n"
        try:
            found = commands(line)
        except SyntaxProblem as e:
            self.code = 2
            return f"-bash: {e}\n"
        out = ""
        for joint, pipeline in found:
            if self.closed or len(out) > SCREEN:
                break
            if (joint == "&&" and self.code) or (joint == "||" and not self.code):
                continue
            text = ""
            for stage in pipeline:
                text, errors, self.code = self._stage(stage, text, depth, line)
                if apart is None:
                    out += errors
                else:
                    apart.append(errors)
            out += text
        return out

    def _expand(self, word, depth):
        text, wild = "", False
        for part, kind in word:
            if kind != "single":
                if not text and kind == "raw" and re.match(r"~(/|$)", part):
                    part = self.home + part[1:]
                part = re.sub(r"\$\((?:[^()]|\([^()]*\))*\)|\$\{(\w+)\}|\$(\w+|\?|\$)", lambda m: self._value(m, depth), part)
                wild = wild or (kind == "raw" and ("*" in part or "?" in part))
            text += part
        if wild:
            pattern = self.path(text)
            hits = sorted(p for p in self.box.files if p.count("/") == pattern.count("/") and fnmatch.fnmatchcase(p, pattern) and not posixpath.basename(p).startswith("."))
            if hits:
                return hits if text.startswith("/") else [posixpath.relpath(p, self.cwd) for p in hits]
        return [text]

    def _value(self, m, depth):
        if m[0].startswith("$("):
            return self._line(m[0][2:-1], depth + 1).rstrip("\n")[:4096]
        name = m[1] or m[2]
        return {"?": str(self.code), "$": str(self.box.pid), "PWD": self.cwd}.get(name) or self.env.get(name, "")

    def _stage(self, stage, stdin, depth, line):
        if stage["words"] and stage["words"][0] and stage["words"][0][0][1] == "group":
            place = self.cwd
            errors = []
            out = self._line(stage["words"][0][0][0], depth + 1, errors)
            self.cwd = place
            return out, "".join(errors)[:SCREEN], self.code
        words = [w for word in stage["words"] for w in self._expand(word, depth)][:500]
        while words and re.fullmatch(r"[A-Za-z_]\w*=.*", words[0], re.S):
            name, value = words.pop(0).split("=", 1)
            if len(self.env) < 100:
                self.env[name] = value[:4096]
        out, errors, code = self._command(words, stdin, depth, line) if words else ("", "", 0)
        for op, stream, word in stage["redirects"]:
            path = self._expand(word, depth)[0]
            if op == "<":
                continue
            text = errors if stream == "2" else out
            if path != "/dev/null":
                try:
                    self.box.write(self.path(path), text, append=op == ">>", owner=self.user)
                except OSError as e:
                    return "", f"-bash: {path}: {FILE_ERRORS[type(e)]}\n", 1
            out, errors = (out, "") if stream == "2" else ("", errors)
        return out, errors, code

    def path(self, name):
        return posixpath.normpath("/" + posixpath.join(self.cwd, name)).replace("//", "/")

    def _command(self, words, stdin, depth, line):
        name, args = words[0], words[1:]
        short = posixpath.basename(name)
        if "/" in name and posixpath.dirname(self.path(name)) not in ("/bin", "/usr/bin", "/sbin", "/usr/sbin"):
            return self._execute(name)
        handler = getattr(self, f"do_{short.replace('[', 'test')}", None) if re.fullmatch(r"[a-z0-9_\[]+", short) else None
        if handler:
            try:
                result = handler(args, stdin, depth)
            except OSError as e:
                return "", f"{short}: {FILE_ERRORS.get(type(e), 'Input/output error')}\n", 1
            if result is not None:
                self.sources.add("rule")
                return (*result, "", 0)[:3] if len(result) == 1 else result if len(result) == 3 else (result[0], result[1], 1 if result[1] else 0)
        answer = self.ask(self, " ".join(words), stdin) if self.ask else None
        if answer is not None:
            self.sources.add("model")
            return answer, "", 1 if answer.rstrip().endswith("command not found") else 0
        self.sources.add("nobody")
        if short in REAL:  # silence is less suspicious than a Linux without sed
            return "", "", 0
        return "", f"-bash: {name}: command not found\n", 127

    def _execute(self, name):
        self.sources.add("rule")
        f = self.box.files.get(self.path(name))
        if not f:
            return "", f"-bash: {name}: No such file or directory\n", 127
        if f.is_dir:
            return "", f"-bash: {name}: Is a directory\n", 126
        if not f.mode & 0o111:
            return "", f"-bash: {name}: Permission denied\n", 126
        if f.text.startswith("#!"):
            return "", "", 0
        return "", f"-bash: {name}: cannot execute binary file: Exec format error\n", 126  # makes a bot fetch its builds for other processors too

    def _read(self, tool, names, stdin):
        """(texts, errors)"""
        if not names:
            return [stdin], ""
        texts, errors = [], ""
        for n in names:
            f = self.box.files.get(self.path(n))
            if n == "-":
                texts.append(stdin)
            elif self.path(n) in ("/dev/null", "/dev/zero", "/dev/urandom"):
                texts.append("")
            elif not f or f.is_dir:
                errors += f"{tool}: {n}: {'Is a directory' if f else 'No such file or directory'}\n"
            elif self.user != "root" and not f.mode & 0o004 and f.owner != self.user:
                errors += f"{tool}: {n}: Permission denied\n"
            else:
                texts.append(f.text)
        return texts, errors

    # --- moving around and files

    def do_cd(self, args, stdin, depth):
        target = args[0] if args else self.home
        path = self.old if target == "-" else self.path(target)
        f = self.box.files.get(path)
        if not f or not f.is_dir:
            return "", f"-bash: cd: {target}: {'Not a directory' if f else 'No such file or directory'}\n"
        if self.user != "root" and path.startswith("/root"):
            return "", f"-bash: cd: {target}: Permission denied\n"
        self.old, self.cwd = self.cwd, path
        return ("",)

    def do_pwd(self, args, stdin, depth):
        return (self.cwd + "\n",)

    def do_ls(self, args, stdin, depth):
        letters, names = flags(args)
        out, errors, blocks = "", "", []
        for n in names or ["."]:
            path = self.path(n)
            f = self.box.files.get(path)
            if not f:
                errors += f"ls: cannot access '{n}': No such file or directory\n"
                continue
            if f.is_dir and "d" not in letters:
                if self.user != "root" and path.startswith("/root"):
                    errors += f"ls: cannot open directory '{n}': Permission denied\n"
                    continue
                entries = [(posixpath.basename(p), self.box.files[p]) for p in self.box.children(path)]
                entries = [e for e in entries if not e[0].startswith(".") or set(letters) & set("aA")]
                if "a" in letters:
                    entries = [(".", f), ("..", self.box.files[posixpath.dirname(path)]), *entries]
            else:
                entries = [(n, f)]
            if "l" in letters:
                rows = [f"{'d' if e.is_dir else '-'}{self._rwx(e.mode)} {2 if e.is_dir else 1} {e.owner:<6} {e.owner:<6} {self._human(e.size) if "h" in letters else e.size:>7} {stamp(e.when)} {name}\n" for name, e in entries]
                text = (f"total {sum((e.size + 4095) // 4096 * 4 for _, e in entries)}\n" if f.is_dir and "d" not in letters else "") + "".join(rows)
            else:
                text = ("\n" if "1" in letters else "  ").join(name for name, _ in entries) + ("\n" if entries else "")
            blocks.append((n, text))
        out = "\n".join(f"{n}:\n{t}" for n, t in blocks) if len(names) > 1 else "".join(t for _, t in blocks)
        return out, errors, 2 if errors else 0

    @staticmethod
    def _human(size):
        return str(size) if size < 1024 else f"{size / 1024:.1f}K" if size < 10240 else f"{-(-size // 1024)}K"

    @staticmethod
    def _rwx(mode):
        text = "".join(c if mode >> (8 - i) & 1 else "-" for i, c in enumerate("rwxrwxrwx"))
        return text[:-1] + "t" if mode & 0o1000 else text

    def do_cat(self, args, stdin, depth):
        texts, errors = self._read("cat", flags(args)[1], stdin)
        return "".join(texts), errors

    def do_head(self, args, stdin, depth, tail=False):
        m = re.search(r"(?:-n ?|-)(\d+)", " ".join(args))
        n = min(int(m[1][:6]), 100000) if m else 10
        names = [a for i, a in enumerate(args) if not a.startswith("-") and not (i and args[i - 1] in ("-n", "-c"))]
        texts, errors = self._read("tail" if tail else "head", names, stdin)
        lines = "".join(texts).splitlines(True)
        return "".join(lines[-n:] if tail and n else lines[:n] if not tail else []), errors

    def do_tail(self, args, stdin, depth):
        return self.do_head(args, stdin, depth, tail=True)

    def do_grep(self, args, stdin, depth):
        letters, names = flags(args)
        if not names or "r" in letters or "R" in letters:
            return None
        texts, errors = self._read("grep", names[1:], stdin)
        want = [w.strip("^$").replace(".*", "") for w in names[0].split("|" if "E" in letters else "\\|")]  # shortcut: plain text instead of patterns, so that no attacker pattern can hang the server
        fold = str.lower if "i" in letters else str
        hits = [line for text in texts for line in text.splitlines() if any(fold(w) in fold(line) for w in want) != ("v" in letters)]
        text = f"{len(hits)}\n" if "c" in letters else "" if "q" in letters else "".join(h + "\n" for h in hits)
        return text, errors, 0 if hits else 1

    def do_wc(self, args, stdin, depth):
        letters, names = flags(args)
        texts, errors = self._read("wc", names, stdin)
        text = "".join(texts)
        counts = {"l": text.count("\n"), "w": len(text.split()), "c": len(text)}
        return " ".join(str(counts[k]) for k in counts if k in letters or not letters) + (f" {names[0]}" if names else "") + "\n", errors

    def do_sort(self, args, stdin, depth):
        letters, names = flags(args)
        texts, errors = self._read("sort", names, stdin)
        rows = sorted("".join(texts).splitlines(), reverse="r" in letters)
        return "".join(r + "\n" for r in (dict.fromkeys(rows) if "u" in letters else rows)), errors

    def do_cut(self, args, stdin, depth):
        m = re.search(r"-d ?(\S) ?-f ?(\d)|-f ?(\d) ?-d ?(\S)", " ".join(args))
        if not m:
            return None
        by, n = m[1] or m[4], int(m[2] or m[3])
        names = [a for i, a in enumerate(args) if not a.startswith("-") and args[i - 1] not in ("-d", "-f")]
        texts, errors = self._read("cut", names, stdin)
        return "".join((row.split(by)[n - 1:n] or [""])[0] + "\n" if by in row else row + "\n" for row in "".join(texts).splitlines()), errors

    def do_mkdir(self, args, stdin, depth):
        letters, names = flags(args)
        errors = ""
        for n in names:
            path = self.path(n)
            if self.box.exists(path):
                errors += "" if "p" in letters else f"mkdir: cannot create directory '{n}': File exists\n"
            elif "p" in letters:
                parts = path.strip("/").split("/")
                for i in range(1, len(parts) + 1):
                    if not self.box.exists(p := "/" + "/".join(parts[:i])):
                        self.box.mkdir(p)
            elif not self.box.exists(posixpath.dirname(path)):
                errors += f"mkdir: cannot create directory '{n}': No such file or directory\n"
            else:
                self.box.mkdir(path)
        return "", errors

    def do_touch(self, args, stdin, depth):
        for n in flags(args)[1]:
            if not self.box.exists(self.path(n)):
                self.box.write(self.path(n), "", owner=self.user)
        return ("",)

    def do_rm(self, args, stdin, depth):
        letters, names = flags(args)
        errors = ""
        for n in names:
            f = self.box.files.get(self.path(n))
            if not f:
                errors += "" if "f" in letters else f"rm: cannot remove '{n}': No such file or directory\n"
            elif self.path(n) == "/":
                errors += "rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n"
            elif f.is_dir and not set(letters) & set("rR"):
                errors += f"rm: cannot remove '{n}': Is a directory\n"
            else:
                self.box.remove(self.path(n))
                if self.path(n) == self.cwd or self.cwd.startswith(self.path(n) + "/"):
                    self.cwd = "/"
        return "", errors

    do_unlink = do_rm

    def do_cp(self, args, stdin, depth, move=False):
        tool, names = "mv" if move else "cp", flags(args)[1]
        if len(names) < 2:
            return "", f"{tool}: missing file operand\n"
        *sources, target = names
        errors = ""
        for n in sources:
            f, to = self.box.files.get(self.path(n)), self.path(target)
            if not f:
                errors += f"{tool}: cannot stat '{n}': No such file or directory\n"
            elif f.is_dir:
                errors += "" if move else f"{tool}: -r not specified; omitting directory '{n}'\n"
            else:
                if (there := self.box.files.get(to)) and there.is_dir:
                    to = posixpath.join(to, posixpath.basename(self.path(n)))
                if to != self.path(n):
                    self.box.write(to, f.text, f.mode, f.owner)
                    if move:
                        self.box.remove(self.path(n))
        return "", errors

    def do_mv(self, args, stdin, depth):
        return self.do_cp(args, stdin, depth, move=True)

    def do_chmod(self, args, stdin, depth):
        names = [a for a in args if a not in ("-R", "-f", "-v")]
        errors = ""
        for n in names[1:]:
            if not (f := self.box.files.get(self.path(n))):
                errors += f"chmod: cannot access '{n}': No such file or directory\n"
            elif re.fullmatch(r"[0-7]{3,4}", names[0]):
                f.mode = int(names[0], 8)
            elif "x" in names[0]:
                f.mode = f.mode & ~0o111 if "-" in names[0] else f.mode | 0o111
        return "", errors

    def do_chown(self, args, stdin, depth):
        return ("",)

    do_chattr = do_enable = do_ulimit = do_sync = do_true = do_clear = do_trap = do_set = do_disown = do_wait = do_umask = do_chown

    def do_false(self, args, stdin, depth):
        return "", "", 1

    # --- who and what is this machine

    def do_whoami(self, args, stdin, depth):
        return (self.user + "\n",)

    def do_id(self, args, stdin, depth):
        if args and args[0] == "-u":
            return ("0\n" if self.user == "root" else "1000\n",)
        return ("uid=0(root) gid=0(root) groups=0(root)\n" if self.user == "root" else f"uid=1000({self.user}) gid=1000({self.user}) groups=1000({self.user}),27(sudo)\n",)

    def do_hostname(self, args, stdin, depth):
        return ("10.20.0.21\n" if args[:1] in (["-I"], ["-i"]) else HOST + "\n",)

    def do_uname(self, args, stdin, depth):
        letters = flags(args)[0] or "s"
        parts = {"s": "Linux", "n": HOST, "r": KERNEL, "v": VERSION, "m": "x86_64", "p": "x86_64", "i": "x86_64", "o": "GNU/Linux"}
        return (" ".join(v for k, v in parts.items() if k in letters or "a" in letters) + "\n",)

    def do_nproc(self, args, stdin, depth):
        return ("4\n",)

    def do_arch(self, args, stdin, depth):
        return ("x86_64\n",)

    def do_lscpu(self, args, stdin, depth):
        return ("Architecture:            x86_64\n  CPU op-mode(s):        32-bit, 64-bit\n  Byte Order:            Little Endian\nCPU(s):                  4\n  On-line CPU(s) list:   0-3\nVendor ID:               GenuineIntel\n  Model name:            Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\n",)

    def _up(self):
        s = int(time.time() - self.box.born)
        return f" {time.strftime('%H:%M:%S', time.gmtime())} up {s // 86400} days, {s % 86400 // 3600:2}:{s % 3600 // 60:02},  1 user,  load average: 0.08, 0.03, 0.01\n"

    def do_uptime(self, args, stdin, depth):
        return (self._up(),)

    def do_w(self, args, stdin, depth):
        since = time.strftime("%H:%M", time.gmtime(self.started))
        return (self._up() + f"USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n{self.user:<8} pts/0    {self.ip:<16} {since}    0.00s  0.02s  0.00s w\n",)

    def do_who(self, args, stdin, depth):
        return (f"{self.user:<8} pts/0        {time.strftime('%Y-%m-%d %H:%M', time.gmtime(self.started))} ({self.ip})\n",)

    def do_last(self, args, stdin, depth):
        return (f"{self.user:<8} pts/0        {self.ip:<16} {time.strftime('%a %b %d %H:%M', time.gmtime(self.started))}   still logged in\nreboot   system boot  {KERNEL[:16]} {time.strftime('%a %b %d %H:%M', time.gmtime(self.box.born))}   still running\n",)

    def do_date(self, args, stdin, depth):
        if args and args[0] == "+%s":
            return (f"{int(time.time())}\n",)
        return (time.strftime("%a %b %d %H:%M:%S UTC %Y\n", time.gmtime()),) if not args else None

    def do_free(self, args, stdin, depth):
        rows = (("total", "used", "free", "shared", "buff/cache", "available"), (8045372, 2414100, 412880, 1204, 5218392, 5210344), (0, 0, 0))
        by = 1024 if "m" in flags(args)[0] else 1
        return ("".join(f"{h:>{12 if i else 20}}" for i, h in enumerate(rows[0])) + "\n" + "".join(f"{name:<8}" + "".join(f"{v // by:>12}" for v in row) + "\n" for name, row in (("Mem:", rows[1]), ("Swap:", rows[2]))),) if "h" not in "".join(args) else None

    def do_df(self, args, stdin, depth):
        return ("Filesystem      Size  Used Avail Use% Mounted on\n/dev/root        49G   17G   32G  35% /\ntmpfs           3.9G     0  3.9G   0% /dev/shm\ntmpfs           1.6G  1.1M  1.6G   1% /run\n",)

    def do_ps(self, args, stdin, depth):
        born, me = time.strftime("%b%d", time.gmtime(self.box.born)), self.box.pid
        rows = [("root", 1, "0.0", "?", "/sbin/init"), ("root", 412, "0.0", "?", "/lib/systemd/systemd-journald"), ("root", 731, "0.0", "?", "sshd: /usr/sbin/sshd -D [listener]"),
                ("root", 744, "0.1", "?", "/usr/bin/containerd"), ("www-data", 902, "0.0", "?", "nginx: worker process"), ("deploy", 1187, "0.4", "?", "/usr/bin/node /opt/payments/server.js"),
                (self.user, me, "0.0", "pts/0", "-bash"), (self.user, me + 37, "0.0", "pts/0", "ps " + " ".join(args))]
        if not args:
            return (f"    PID TTY          TIME CMD\n{me:>7} pts/0    00:00:00 bash\n{me + 37:>7} pts/0    00:00:00 ps\n",)
        return ("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n" + "".join(f"{u:<9}{p:>7}  {c}  0.3 {16000 + p % 97 * 811:>6} {4000 + p % 89 * 60:>5} {t:<8} S    {born}   0:0{p % 7} {n}\n" for u, p, c, t, n in rows),)

    def do_ip(self, args, stdin, depth):
        if args and args[0] not in ("a", "addr", "address"):
            return None
        return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    inet 127.0.0.1/8 scope host lo\n2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 qdisc mq state UP group default qlen 1000\n    link/ether 0a:3f:91:c2:5e:17 brd ff:ff:ff:ff:ff:ff\n    inet 10.20.0.21/24 metric 100 brd 10.20.0.255 scope global dynamic ens5\n",)

    def do_ifconfig(self, args, stdin, depth):
        return ("ens5: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 9001\n        inet 10.20.0.21  netmask 255.255.255.0  broadcast 10.20.0.255\n        ether 0a:3f:91:c2:5e:17  txqueuelen 1000  (Ethernet)\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n",)

    def do_netstat(self, args, stdin, depth):
        return ("Active Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address           Foreign Address         State\n" + "".join(f"tcp        0      0 {a:<23} {b:<23} {s}\n" for a, b, s in (
            ("0.0.0.0:22", "0.0.0.0:*", "LISTEN"), ("0.0.0.0:80", "0.0.0.0:*", "LISTEN"), ("127.0.0.1:3000", "0.0.0.0:*", "LISTEN"), ("10.20.0.21:41822", "10.20.0.12:5432", "ESTABLISHED"))),)

    do_ss = do_netstat

    # --- the shell itself

    def do_echo(self, args, stdin, depth):
        letters = ""
        while args and re.fullmatch(r"-[neE]+", args[0]):
            letters += args.pop(0)
        text = " ".join(args)
        if "e" in letters:  # Telnet bots recognise a real shell by its answer to echo -e "\x67..."
            text = re.sub(r"\\x([0-9a-fA-F]{1,2})|\\0?([0-7]{1,3})", lambda m: chr(int(m[1], 16) if m[1] else int(m[2], 8) & 255), text).replace("\\n", "\n").replace("\\t", "\t")
        return (text + ("" if "n" in letters else "\n"),)

    def do_printf(self, args, stdin, depth):
        return (self.do_echo(["-ne", args[0]], stdin, depth)[0],) if len(args) == 1 else None

    def do_history(self, args, stdin, depth):
        if "c" in flags(args)[0]:
            self.box.history.clear()
            return ("",)
        return ("".join(f"{i:>5}  {h}\n" for i, h in enumerate(self.box.history, 1)),)

    def do_export(self, args, stdin, depth):
        for a in args:
            name, _, value = a.partition("=")
            if len(self.env) < 100:
                self.env[name[:100]] = value[:4096]
        return ("",)

    def do_unset(self, args, stdin, depth):
        for a in args:
            self.env.pop(a, None)
        return ("",)

    def do_env(self, args, stdin, depth):
        return ("".join(f"{k}={v}\n" for k, v in self.env.items()) + f"PWD={self.cwd}\n",)

    def do_exit(self, args, stdin, depth):
        self.closed = True
        return ("",)

    do_logout = do_exit

    def do_sudo(self, args, stdin, depth):
        words = [a for a in args if a not in ("-S", "-n", "-E", "-H", "-i")]
        if words[:1] in (["su"], ["-l"], []) or "-i" in args:
            return self.do_su([], stdin, depth) if words[:1] == ["su"] or "-i" in args else ("usage: sudo -h | -K | -k | -V\n",)
        user, self.user = self.user, "root"
        try:
            return self._command(words, stdin, depth, "")
        finally:
            self.user = user

    def do_su(self, args, stdin, depth):
        self.user = "root"
        return ("",)

    def do_bash(self, args, stdin, depth):
        if "-c" in args[:-1]:
            return self._line(args[args.index("-c") + 1], depth + 1), "", self.code
        names = [a for a in args if not a.startswith("-")]
        if not names and not stdin:
            return ("",)
        texts, errors = self._read("bash", names[:1], stdin)
        return "".join(self._line(t, depth + 1) for t in texts if "\ufffd" not in t), errors

    do_sh = do_dash = do_bash

    def do_eval(self, args, stdin, depth):
        return self._line(" ".join(args), depth + 1), "", self.code

    def do_nohup(self, args, stdin, depth):
        return self._command(args, stdin, depth, "") if args else ("", "nohup: missing operand\n")

    do_exec = do_time = do_command = do_nohup

    def do_busybox(self, args, stdin, depth):
        if not args:
            return ("BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n",)
        if hasattr(self, f"do_{args[0]}"):
            return self._command(args, stdin, depth, "")
        return "", f"{args[0]}: applet not found\n", 127  # the exact words Mirai-like bots wait for

    def do_which(self, args, stdin, depth):
        there = [a for a in flags(args)[1] if self.box.exists(f"/usr/bin/{a}")]
        return "".join(f"/usr/bin/{a}\n" for a in there), "", 0 if there else 1

    def do_type(self, args, stdin, depth):
        return self.do_which(args, stdin, depth)

    def do_test(self, args, stdin, depth):
        args = [a for a in args if a != "]"]
        if len(args) == 2 and args[0] in ("-f", "-e", "-d", "-x", "-s", "-r", "-w"):
            f = self.box.files.get(self.path(args[1]))
            return "", "", 0 if f and (args[0] != "-d" or f.is_dir) and (args[0] != "-f" or not f.is_dir) and (args[0] != "-x" or f.mode & 0o111) else 1
        if len(args) == 3 and args[1] in ("=", "==", "!="):
            return "", "", int((args[0] == args[2]) == (args[1] == "!="))
        return "", "", 0 if len(args) == 1 and args[0] else 1

    def do_sleep(self, args, stdin, depth):
        return ("",)  # shortcut: does not wait, a held connection costs us as much as the attacker

    def do_passwd(self, args, stdin, depth):
        return ("passwd: password updated successfully\n",)

    do_chpasswd = do_chown

    def do_kill(self, args, stdin, depth):
        return ("",)

    do_pkill = do_killall = do_kill

    def do_crontab(self, args, stdin, depth):
        if "-r" in args:
            self.box.crontab = ""
        elif "-l" in args:
            return (self.box.crontab, "") if self.box.crontab else ("", f"no crontab for {self.user}\n")
        else:
            texts, errors = self._read("crontab", flags(args)[1], stdin)
            self.box.crontab = "".join(texts)[:16384]
            return "", errors
        return ("",)

    def do_base64(self, args, stdin, depth):
        letters, names = flags([a.replace("--decode", "-d") for a in args])
        texts, errors = self._read("base64", names, stdin)
        text = "".join(texts)
        if "d" not in letters:
            return base64.encodebytes(text.encode("utf-8", "replace")).decode(), errors
        try:
            return base64.b64decode("".join(text.split()) + "===").decode("utf-8", "replace"), errors
        except (binascii.Error, ValueError):
            return "", "base64: invalid input\n"

    def do_ssh(self, args, stdin, depth):
        if "-V" in args:
            return "", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.7, OpenSSL 3.0.2 15 Mar 2022\n", 0
        target = next((a for a in args if "@" in a or re.fullmatch(r"[\w-]+(\.[\w-]+)+", a)), None)
        return "", f"ssh: connect to host {target.split('@')[-1].split(':')[0]} port 22: Connection timed out\n" if target else "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] destination [command]\n", 255

    do_scp = do_ssh

    def do_sshpass(self, args, stdin, depth):
        return self.do_ssh(args[2:] if args[:1] == ["-p"] else args, stdin, depth)

    def do_iptables(self, args, stdin, depth):
        return ("Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\n\nChain FORWARD (policy ACCEPT)\ntarget     prot opt source               destination\n\nChain OUTPUT (policy ACCEPT)\ntarget     prot opt source               destination\n" if "-L" in args else "",)

    def do_systemctl(self, args, stdin, depth):
        return ("",) if args[:1] and args[0] in ("start", "stop", "restart", "enable", "disable", "daemon-reload", "mask") else None

    def do_python3(self, args, stdin, depth):
        return ("Python 3.10.12\n",) if args[:1] in (["-V"], ["--version"]) else None

    # --- downloads: the address is recorded, nothing is ever fetched

    def _download(self, args, tool):
        if tool == "wget":  # -qO- and -O- are one word for "-q -O -"
            args = [w for a in args for w in re.sub(r"^-([a-zA-Z]*)O(\S+)$", r"-\1 -O \2", a).split(" ")]
        spots = [a for a in args if re.match(r"(?:https?|ftp)://", a) or (not a.startswith("-") and re.match(r"[\w.-]+\.\w+(?::\d+)?/", a))]
        if not spots:
            return "", {"wget": "wget: missing URL\n", "curl": "curl: try 'curl --help' for more information\n"}[tool]
        url = spots[0] if "://" in spots[0] else "http://" + spots[0]
        try:
            host, name = urlsplit(url).hostname or "", posixpath.basename(urlsplit(url).path) or "index.html"
        except ValueError:
            return "", f"{tool}: bad address\n"
        letters = flags(args)[0]
        target = None if tool == "curl" and "O" not in letters else name
        for option in ("-O", "-o", "--output") if tool == "curl" else ("-O", "--output-document"):
            if option in args[:-1] and not (tool == "curl" and option == "-O"):
                target = args[args.index(option) + 1]
        noise = random.Random(hashlib.sha256(url.encode()).digest())
        body = "\x7fELF\x02\x01\x01" + "\ufffd" * noise.randint(300, 1500)  # shortcut: attackers who look inside notice; fetching the real file would make this server a tool of theirs
        if target in (None, "-", "/dev/stdout"):
            return (body,)
        self.box.write(self.path(target), body, owner=self.user)
        if tool == "curl" or "q" in letters:
            return ("",)
        size, now = self.box.files[self.path(target)].size, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        return "", f"--{now}--  {url}\nConnecting to {host}... connected.\nHTTP request sent, awaiting response... 200 OK\nLength: {size} [application/octet-stream]\nSaving to: '{target}'\n\n{target}  100%[===================>] {size}  --.-KB/s    in 0.02s\n\n{now} (212 KB/s) - '{target}' saved [{size}/{size}]\n\n", 0

    def do_wget(self, args, stdin, depth):
        return self._download(args, "wget")

    def do_curl(self, args, stdin, depth):
        return self._download(args, "curl")
