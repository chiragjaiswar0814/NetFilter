import argparse
import socket
import threading
import time


def _serve_once(host: str, port: int, ready: threading.Event) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)
    ready.set()

    conn, addr = srv.accept()
    with conn:
        _ = addr
        conn.settimeout(2.0)
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
        except socket.timeout:
            pass

    srv.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate local cleartext credential traffic over TCP (localhost).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2121)
    parser.add_argument(
        "--message",
        default="USER admin\r\nPASS secret_password\r\n",
        help="Payload to send over the TCP connection.",
    )
    args = parser.parse_args()

    ready = threading.Event()
    t = threading.Thread(target=_serve_once, args=(args.host, args.port, ready), daemon=True)
    t.start()

    if not ready.wait(timeout=2.0):
        raise RuntimeError("Server did not start in time")

    time.sleep(0.1)

    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli.connect((args.host, args.port))
    with cli:
        cli.sendall(args.message.encode("utf-8", errors="ignore"))
        try:
            cli.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    t.join(timeout=2.0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
