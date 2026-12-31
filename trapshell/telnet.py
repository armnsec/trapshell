"""Telnet, the protocol of the Mirai family. Plain sockets from the standard library."""
import asyncio

from .door import visit

IAC, SB, SE, WILL, WONT = 255, 250, 240, 251, 252
LINE = 4096


async def read_line(reader):
    """One line without the negotiation bytes, or None at the end."""
    data = bytearray()
    while len(data) < LINE:
        b = await reader.read(1)
        if not b:
            return data.decode("utf-8", "replace") if data else None
        c = b[0]
        if c == IAC:
            c = (await reader.read(1) or b"\0")[0]
            if c == SB:
                previous = 0
                for _ in range(1000):
                    n = (await reader.read(1) or b"\xf0")[0]
                    if previous == IAC and n == SE or reader.at_eof():
                        break
                    previous = n
            elif WILL <= c <= 254:
                await reader.read(1)
        elif c in (10, 0) or c == 13:
            if c == 10 or data:
                if c == 13:  # the end is \r\n or \r\0: take the second half too, it would count as an empty line
                    try:
                        await asyncio.wait_for(reader.readexactly(1), 0.05)
                    except (asyncio.TimeoutError, asyncio.IncompleteReadError):
                        pass
                return data.decode("utf-8", "replace")
        elif c in (8, 127):
            del data[-1:]
        elif c != 3:
            data.append(c)
    return data.decode("utf-8", "replace")


async def serve(house, host, port):
    async def visitor(reader, writer):
        ip = writer.get_extra_info("peername")[0]
        if not house.enter(ip):
            writer.close()
            return
        session = house.store.open(ip, "telnet")

        def write(text):
            writer.write(text.encode("utf-8", "replace").replace(b"\n", b"\r\n"))

        async def read():
            await asyncio.wait_for(writer.drain(), 20)  # a visitor who never reads must not fill our memory
            return await read_line(reader)

        try:
            write("Ubuntu 22.04.4 LTS\n")
            for _ in range(6):
                write("pay-web02 login: ")
                user = await asyncio.wait_for(read(), 60)
                if user is None:
                    return
                writer.write(bytes([IAC, WILL, 1]) + b"Password: ")
                password = await asyncio.wait_for(read(), 60)
                writer.write(bytes([IAC, WONT, 1]) + b"\r\n")
                if password is None:
                    return
                if house.check(session, ip, user, password):
                    await visit(house, session, house.shell(ip, user), read, write)
                    return
                await asyncio.sleep(0.5)
                write("Login incorrect\n")
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            house.store.close(session)
            house.leave(ip)
            writer.close()

    return await asyncio.start_server(visitor, host, port)
