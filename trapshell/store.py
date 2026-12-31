"""Everything that happened, in one SQLite file."""
import sqlite3
import time

TABLES = """
create table if not exists sessions (id integer primary key, started real, ended real, ip text, protocol text, client text, user text);
create table if not exists logins (id integer primary key, session integer, at real, user text, password text, ok integer, bait_of text);
create table if not exists commands (id integer primary key, session integer, at real, cwd text, line text, output text, source text);
create table if not exists bait (secret text primary key, ip text);
create index if not exists by_ip on sessions (ip);
create index if not exists logins_of on logins (session);
create index if not exists commands_of on commands (session);
"""


def text(value, limit):
    """Attackers send broken characters and endless lines."""
    return str(value).encode("utf-8", "replace").decode()[:limit]


class Store:
    def __init__(self, path, read_only=False):
        self.db = sqlite3.connect(f"file:{path}?mode=ro" if read_only else str(path), uri=read_only, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        if not read_only:
            self.db.execute("pragma journal_mode=wal")
            self.db.executescript(TABLES)

    def _write(self, sql, *values):
        with self.db:
            return self.db.execute(sql, values).lastrowid

    def open(self, ip, protocol, client="", at=None):
        return self._write("insert into sessions (started, ip, protocol, client) values (?,?,?,?)", at or time.time(), ip, protocol, text(client, 200))

    def client(self, session, name):
        self._write("update sessions set client = ? where id = ?", text(name, 200), session)

    def close(self, session):
        self._write("update sessions set ended = ? where id = ? and ended is null", time.time(), session)

    def bait_of(self, password):
        """The address a password was planted for, when it is one of our fake secrets."""
        row = self.db.execute("select ip from bait where secret = ?", (text(password, 200),)).fetchone()
        return row and row["ip"]

    def login(self, session, user, password, ok, bait=None):
        self._write("insert into logins (session, at, user, password, ok, bait_of) values (?,?,?,?,?,?)", session, time.time(), text(user, 200), text(password, 200), ok, bait)
        if ok:
            self._write("update sessions set user = ? where id = ?", text(user, 200), session)

    def command(self, session, cwd, line, output, source):
        self._write("insert into commands (session, at, cwd, line, output, source) values (?,?,?,?,?,?)", session, time.time(), text(cwd, 500), text(line, 4096), text(output, 4000), source)

    def plant(self, ip, secrets):
        with self.db:
            self.db.executemany("insert or ignore into bait values (?,?)", [(s, ip) for s in secrets])

    def rows(self, sql, *values):
        return [dict(r) for r in self.db.execute(sql, values)]

    def sessions(self):
        """Every visit with its logins and commands."""
        found = {s["id"]: {**s, "logins": [], "commands": []} for s in self.rows("select * from sessions order by id")}
        for table in ("logins", "commands"):
            for r in self.rows(f"select * from {table} order by id"):
                if r["session"] in found:
                    found[r["session"]][table].append(r)
        return list(found.values())

