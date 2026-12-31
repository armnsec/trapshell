"""The machine the attacker believes to be on: files in memory and a handful of made-up facts. Nothing here is real."""
import hashlib
import posixpath
import random
import threading
import time

ROOM = 256 * 1024  # bytes an attacker may write
FILES = 400  # and as many files
PROGRAMS = """arch awk base64 bash busybox cat chattr chmod chown chpasswd clear cp crontab curl cut date df dpkg echo env false file find free grep head hostname id ifconfig ip iptables journalctl kill killall
last locale ls lsblk lscpu lsmod lsof mkdir more mount mv nano nc netstat node nohup nproc openssl passwd perl ping pkill printf ps psql pwd python3 rm rsync scp sed sh sleep sort ss ssh stat strings su sudo
systemctl tail tar tee test top touch tr uname uniq unlink unzip uptime vi vim w wc wget which who whoami xargs zcat""".split()
HOST = "pay-web02"


class Full(OSError):
    pass


class File:
    def __init__(self, text="", mode=0o644, owner="root", when=None, pretend=None):
        self.pretend, self.text, self.mode, self.owner, self.when = pretend, text, mode, owner, when or time.time()

    is_dir = property(lambda self: self.text is None)
    size = property(lambda self: 4096 if self.is_dir else self.pretend or len(self.text.encode("utf-8", "replace")))


def secret(seed, name):
    """A password that is different for every visitor: whoever uses it later was here or got it from someone who was."""
    return f"{name}-{hashlib.sha256(f'{seed}/{name}'.encode()).hexdigest()[:10]}"


class Box:
    def __init__(self, seed):
        chance = random.Random(seed)
        self.lock = threading.Lock()  # the same address may be connected twice
        self.seed, self.born = seed, time.time() - chance.randint(20, 200) * 86400 - chance.randint(0, 86399)
        self.secrets = {name: secret(seed, name) for name in ("pgadmin", "backup")}
        self.env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "SHELL": "/bin/bash", "TERM": "xterm", "LANG": "C.UTF-8"}
        self.history, self.files, self.crontab, self.pid = [], {}, "", chance.randint(9000, 28000)
        old = self.born + 3600
        for path in ("/bin /boot /dev /etc /etc/cron.d /etc/ssh /home /home/deploy /home/deploy/.ssh /lib /media /mnt /opt /opt/payments /proc /root /root/.ssh /run "
                     "/sbin /srv /sys /tmp /usr /usr/bin /usr/local /usr/local/bin /var /var/backups /var/log /var/run /var/tmp /var/www /var/www/html /dev/shm").split():
            self.files[path] = File(None, 0o1777 if path in ("/tmp", "/var/tmp", "/dev/shm") else 0o700 if path.startswith("/root") else 0o755, when=old)
        self.files["/"] = File(None, 0o755, when=old)
        users = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsshd:x:110:65534::/run/sshd:/usr/sbin/nologin\npostgres:x:113:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\ndeploy:x:1000:1000:deploy,,,:/home/deploy:/bin/bash\n"
        for path, text, mode in (
            ("/etc/passwd", users, 0o644),
            ("/etc/shadow", "".join(f"{u}:{'$6$' + hashlib.sha256(f'{seed}{u}'.encode()).hexdigest()[:16] + '$' + hashlib.sha512(f'{seed}{u}'.encode()).hexdigest()[:86] if u in ('root', 'deploy') else '*'}:19731:0:99999:7:::\n" for u in ("root", "daemon", "www-data", "sshd", "postgres", "deploy")), 0o640),
            ("/etc/hostname", HOST + "\n", 0o644),
            ("/etc/hosts", f"127.0.0.1 localhost\n127.0.1.1 {HOST}\n10.20.0.12 pay-db01\n10.20.0.30 backup01\n", 0o644),
            ("/etc/issue", "Ubuntu 22.04.4 LTS \\n \\l\n\n", 0o644),
            ("/etc/os-release", 'PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="22.04.4 LTS (Jammy Jellyfish)"\nID=ubuntu\nID_LIKE=debian\n', 0o644),
            ("/etc/resolv.conf", "nameserver 127.0.0.53\noptions edns0 trust-ad\n", 0o644),
            ("/etc/crontab", "SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n30 2 * * * root /opt/payments/backup.sh\n", 0o644),
            ("/proc/cpuinfo", "".join(f"processor\t: {i}\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\ncpu MHz\t\t: 2499.998\ncache size\t: 36608 KB\ncpu cores\t: 2\n\n" for i in range(4)), 0o444),
            ("/proc/meminfo", "MemTotal:        8045372 kB\nMemFree:          412880 kB\nMemAvailable:    5210344 kB\nBuffers:          188204 kB\nCached:          4630112 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n", 0o444),
            ("/proc/version", "Linux version 5.15.0-107-generic (buildd@lcy02-amd64-017) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) #117-Ubuntu SMP Fri Apr 26 12:26:49 UTC 2024\n", 0o444),
            ("/proc/mounts", "/dev/root / ext4 rw,relatime,discard,errors=remount-ro 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0\n", 0o444),
            ("/opt/payments/.env", f"APP_ENV=production\nDB_HOST=10.20.0.12\nDB_USER=pgadmin\nDB_PASSWORD={self.secrets['pgadmin']}\nLOG_LEVEL=warning\n", 0o600),
            ("/opt/payments/backup.sh", f"#!/bin/bash\n# nightly dump, copied to backup01\nexport PGPASSWORD='{self.secrets['pgadmin']}'\npg_dump -h 10.20.0.12 -U pgadmin payments | gzip > /var/backups/payments.sql.gz\nsshpass -p '{self.secrets['backup']}' scp /var/backups/payments.sql.gz backup@10.20.0.30:/data/\n", 0o750),
            ("/var/backups/payments.sql.gz", "\x1f\ufffd\x08\x00" + "\ufffd" * 60, 0o600),
            ("/var/log/auth.log", "", 0o640), ("/var/log/syslog", "", 0o640), ("/var/log/wtmp", "", 0o664),
            ("/var/www/html/index.html", "<!doctype html><title>Payments</title><h1>It works</h1>\n", 0o644),
            ("/root/.bash_history", "cd /opt/payments\nnano .env\n./backup.sh\nsystemctl restart payments\ntail -f /var/log/syslog\n", 0o600),
            ("/root/.bashrc", "# ~/.bashrc\n", 0o644),
            ("/root/.ssh/authorized_keys", "", 0o600),
            ("/home/deploy/.ssh/known_hosts", "|1|kZ3v0S1q2n8=|p0c1Yw5l9aE= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n", 0o644),
        ):
            self.files[path] = File(text, mode, "deploy" if path.startswith("/home/deploy") else "root", old)
        for name in PROGRAMS:  # a well-known bot runs `ls -lh $(which ls)` to find traps like this one
            self.files[f"/usr/bin/{name}"] = File("\x7fELF\x02\x01\x01" + "\ufffd" * 60, 0o755, when=old - 86400 * 30, pretend=random.Random(name).randint(14, 300) * 1000 + 328)
        self.planted, self.ours = set(self.files), len(self.files)

    def exists(self, path):
        return path in self.files

    def children(self, path):
        prefix = path.rstrip("/") + "/"
        return sorted(p for p in self.files if p.startswith(prefix) and p != "/" and "/" not in p[len(prefix):])

    def write(self, path, text, mode=None, owner="root", append=False):
        parent, old = self.files.get(posixpath.dirname(path)), self.files.get(path)
        if not parent or not parent.is_dir:
            raise FileNotFoundError(path)
        if old and old.is_dir:
            raise IsADirectoryError(path)
        new = File((old.text if append and old else "") + text, mode or (old.mode if old else 0o644), old.owner if old else owner)
        used = sum(f.size for p, f in self.files.items() if p not in self.planted and not f.is_dir and p != path)
        if used + new.size > ROOM or (not old and len(self.files) >= self.ours + FILES):
            raise Full(path)
        self.files[path] = new
        self.planted.discard(path)

    def mkdir(self, path):
        if len(self.files) >= self.ours + FILES:
            raise Full(path)
        self.files[path] = File(None, 0o755)

    def remove(self, path):
        for p in [p for p in self.files if p == path or p.startswith(path.rstrip("/") + "/")]:
            if p != "/":
                del self.files[p]
