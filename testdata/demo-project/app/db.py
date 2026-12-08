import socket


def connect(host, port):
    s = socket.create_connection((host, port), timeout=3)
    return Connection(s)


class Connection:
    def __init__(self, sock):
        self.sock = sock

    def query(self, sql):
        self.sock.sendall(sql.encode())
        return []
