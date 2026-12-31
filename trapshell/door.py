"""Who gets in, and what happens to a visitor. Shared by every protocol."""
import asyncio
import hashlib
import time
from collections import Counter

from .box import Box
from .shell import Shell

LINES, MINUTES, VISITORS, PER_IP, BOXES = 300, 15, 60, 5, 500


class House:
    def __init__(self, store, answers=None):
        self.store, self.answers = store, answers
        self.boxes, self.here, self.tries, self.accepted = {}, Counter(), Counter(), {}

    def enter(self, ip):
        """False when the house is full."""
        if self.here.total() >= VISITORS or self.here[ip] >= PER_IP:
            return False
        self.here[ip] += 1
        return True

    def leave(self, ip):
        self.here[ip] -= 1
        if self.here[ip] <= 0:
            del self.here[ip]

    def check(self, session, ip, user, password):
        """Refuse the first tries, like a server with a weak but not empty password. The accepted pair stays right for this address."""
        if len(self.tries) > 20000:
            self.tries.clear()
        if len(self.accepted) > 20000:
            self.accepted.clear()
        self.tries[ip] += 1
        need = 2 + hashlib.sha256(ip.encode()).digest()[0] % 3  # 2 to 4: a server that takes the very first password looks like a trap
        right = self.accepted.get((ip, user))
        bait = self.store.bait_of(password)  # a planted password opens the door at once: now two addresses are connected
        ok = bool(user and password) and bool(bait or (password == right if right else self.tries[ip] >= need))
        self.store.login(session, user, password, ok, bait)
        if ok:
            self.accepted[ip, user] = password
        return ok

    def shell(self, ip, user):
        """The same address finds its own files again."""
        box = self.boxes.pop(ip, None) or Box(ip)
        self.boxes[ip] = box
        while len(self.boxes) > BOXES:
            del self.boxes[next(iter(self.boxes))]
        self.store.plant(ip, box.secrets.values())
        name = user if user.isalnum() and len(user) < 20 else "root"
        return Shell(box, name, ip, self.answers)


async def visit(house, session, shell, read, write):
    """One visitor at the prompt. `read` gives a line or None, `write` shows text."""
    write(f"Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-107-generic x86_64)\n\nLast login: {time.strftime('%a %b %d %H:%M:%S %Y', time.gmtime(shell.box.born + 86400 * 9))} from 10.20.0.5\n")
    until = time.monotonic() + MINUTES * 60
    for _ in range(LINES):
        write(shell.prompt)
        try:
            line = await asyncio.wait_for(read(), min(300, until - time.monotonic()))
        except (TimeoutError, asyncio.TimeoutError):
            write("\ntimed out waiting for input: auto-logout\n")
            return
        if line is None:
            return
        await answer(house, session, shell, line, write)
        if shell.closed or time.monotonic() > until:
            return


async def answer(house, session, shell, line, write):
    if not line.strip():
        return
    cwd = shell.cwd
    out, source = await asyncio.to_thread(shell.run, line)  # the model may take seconds, other visitors must not wait
    house.store.command(session, cwd, line, out, source)
    write(out)
