import socket, struct, zlib, threading, itertools

KEY = bytes.fromhex("139d53cbe5f004eb3b8b9e")
OPCODE_UNLOCK = 0x01
COMMAND_HANDLE = 0x0015
HOST = "0.0.0.0"
PORT = 9101

counter_gen = itertools.count(0xF000)
counter_lock = threading.Lock()

def next_counter():
    with counter_lock:
        return next(counter_gen)

def build_frame(opcode, counter, challenge):
    plain = bytes([opcode, counter & 0xff, (counter >> 8) & 0xff]) + challenge
    plain += struct.pack("<I", zlib.crc32(plain) & 0xffffffff)
    return bytes(plain[i] ^ KEY[i] for i in range(11))

def handle(conn, addr):
    f = conn.makefile("rwb", buffering=0)
    try:
        for raw in f:
            line = raw.decode(errors="replace").strip()
            if not line:
                continue
            parts = line.split()
            if parts[0] == "NOTIFY" and len(parts) >= 3:
                challenge = bytes.fromhex(parts[2])
                if len(challenge) == 4:
                    frame = build_frame(OPCODE_UNLOCK, next_counter(), challenge)
                    out = "WRITE 0x%04x %s\n" % (COMMAND_HANDLE, frame.hex())
                    f.write(out.encode())
                    print(addr, "<-", line, "  ->", out.strip())
                else:
                    print(addr, "NOTIFY ignorato:", line)
    except Exception as e:
        print(addr, "errore:", e)
    finally:
        conn.close()

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(5)
    print("in ascolto su %s:%d" % (HOST, PORT))
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle, args=(conn, addr), daemon=True).start()

if __name__ == "__main__":
    main()