import json
import socket
import threading

import pytest

from netscan.cli import main
from netscan.discovery import expand_targets, tcp_ping
from netscan.portscan import clean_banner, scan_port
from netscan.services import parse_ports


def test_parse_ports_mixed():
    assert parse_ports("22, 80,8000-8002") == [22, 80, 8000, 8001, 8002]


def test_parse_ports_invalid():
    with pytest.raises(ValueError):
        parse_ports("70000")


def test_expand_cidr():
    assert len(expand_targets("192.168.1.0/30")) == 2
    assert expand_targets("10.0.0.5") == ["10.0.0.5"]


@pytest.fixture
def banner_server():
    """Petit serveur local qui envoie une bannière, comme un vrai SSH."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            conn.sendall(b"SSH-2.0-TestServer\r\n")
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    yield port
    srv.close()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_open_port_and_banner(banner_server):
    r = scan_port("127.0.0.1", banner_server, timeout=1)
    assert r.state == "open"
    assert r.banner == "SSH-2.0-TestServer"


def test_closed_port():
    assert scan_port("127.0.0.1", free_port(), timeout=1).state == "closed"


def test_tcp_ping_localhost(banner_server):
    assert tcp_ping("127.0.0.1", ports=(banner_server,))


def test_cli_end_to_end(banner_server, tmp_path):
    rc = main(["127.0.0.1", "-p", str(banner_server), "--no-ping",
               "-o", str(tmp_path)])
    assert rc == 0
    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert data["stats"]["open_ports"] == 1
    assert list(tmp_path.glob("*.html")) and list(tmp_path.glob("*.csv"))


def test_clean_banner_binary():
    mysql_like = b"J\x00\x00\x00\x0a8.4.3\x00\x08\x00\x00\x00abc"
    assert clean_banner(mysql_like) == "8.4.3"
    assert clean_banner(b"SSH-2.0-OpenSSH_9.6\r\n") == "SSH-2.0-OpenSSH_9.6"
