"""SSH, where most password guessing happens. The protocol comes from asyncssh, the machine behind it is the same pretend one."""
import asyncio
import os
from pathlib import Path

import asyncssh

from .door import answer, visit

BANNER = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.7"
CHANNELS, LOGIN_SECONDS, LINE = 4, 60, 4096


def host_key(path):
    """The same key after every restart, otherwise returning visitors get a warning."""
    if path.exists():
        return asyncssh.read_private_key(path)
    key = asyncssh.generate_private_key("ssh-ed25519")
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(key.export_private_key())
    return key


async def serve(house, host, port, key_file=Path("trap_host_key")):
    class Visitor(asyncssh.SSHServer):
        inside = session = None

        def connection_made(self, conn):
            self.conn, self.ip, self.channels, self.tries = conn, conn.get_extra_info("peername")[0], 0, 0
            if not house.enter(self.ip):
                conn.abort()
                return
            self.inside = True
            self.session = house.store.open(self.ip, "ssh")

        def connection_lost(self, exc):
            if self.inside:
                house.store.close(self.session)
                house.leave(self.ip)
                self.inside = None

        def begin_auth(self, user):
            return True

        def password_auth_supported(self):
            return True

        def kbdint_auth_supported(self):
            return False

        def validate_password(self, user, password):
            if not self.inside or self.tries >= 6:
                self.conn.abort()
                return False
            self.tries += 1
            if self.tries == 1:
                house.store.client(self.session, self.conn.get_extra_info("client_version", ""))
            return house.check(self.session, self.ip, user, password)

        # tunnels and file transfer stay closed: asyncssh refuses them unless a server says otherwise

    async def process(p):
        visitor = p.get_extra_info("connection").get_owner()
        visitor.channels += 1
        try:
            if visitor.channels > CHANNELS or p.subsystem:
                p.exit(1)
                return
            shell = house.shell(visitor.ip, p.get_extra_info("username"))

            async def read():
                await asyncio.wait_for(p.stdout.drain(), 20)
                while True:
                    try:
                        line = await p.stdin.readuntil("\n") if p.term_type else await p.stdin.readline()
                    except asyncio.IncompleteReadError as e:
                        line = e.partial
                    except asyncssh.TerminalSizeChanged:
                        continue
                    except (asyncssh.BreakReceived, asyncssh.SignalReceived):
                        return ""
                    return line.rstrip("\r\n")[:LINE] if line else None

            if p.command is not None:  # ssh host 'command', the usual way of bots
                await answer(house, visitor.session, shell, p.command[:LINE], p.stdout.write)
            else:
                await visit(house, visitor.session, shell, read, p.stdout.write)
            await asyncio.wait_for(p.stdout.drain(), 20)
            p.exit(shell.code if 0 <= shell.code < 256 else 1)
        except (OSError, asyncio.TimeoutError, asyncssh.Error):
            p.close()
        finally:
            visitor.channels -= 1

    return await asyncssh.create_server(Visitor, host, port, server_host_keys=[host_key(key_file)], process_factory=process, server_version=BANNER, login_timeout=LOGIN_SECONDS,
                                        encoding="utf-8", errors="replace", line_editor=True, max_pktsize=32768, window=64 * 1024, keepalive_interval=60, sftp_factory=None, allow_scp=False,
                                        agent_forwarding=False, x11_forwarding=False, public_key_auth=False, gss_host=None)
