import base64, os, socket, sys, threading, time

ports = {int(p) for p in sys.argv[1].split(",")}

def watch_stdin():
    sys.stdin.read()          # retorna quando o app fecha o stdin
    os._exit(0)

threading.Thread(target=watch_stdin, daemon=True).start()
try:
    # SOCK_DGRAM entrega o pacote já sem o cabeçalho de enlace
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(3))
except OSError as e:
    print("ERR", e, flush=True)
    sys.exit(1)
print("READY", flush=True)
while True:
    data, addr = s.recvfrom(65535)
    if len(data) < 40 or (addr[0] == "lo" and addr[2] == 4):  # evita duplicata no loopback
        continue
    v = data[0] >> 4
    if v == 4 and data[9] == 6:
        o = (data[0] & 15) * 4
    elif v == 6 and data[6] == 6:
        o = 40
    else:
        continue
    if {int.from_bytes(data[o:o+2], "big"), int.from_bytes(data[o+2:o+4], "big")} & ports:
        print("P", time.time(), base64.b64encode(data).decode(), flush=True)
