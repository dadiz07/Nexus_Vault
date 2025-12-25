#!/usr/bin/env python3
import socket
import time

SERVER_HOST = "127.0.0.1"   # change if needed
SERVER_PORT = 12345         # same as your server

# === Configuration ===
WRONG_SECRET = "wrongword"
SECRET_WORD = "boxentriq"
CODEWORD = "t00ls_4re_4ws0me_4always_remember_this"

# === Helpers ===
def recv_until(sock, markers, timeout=5):
    sock.settimeout(timeout)
    data = b""
    while True:
        try:
            chunk = sock.recv(1024)
            if not chunk:
                break
            data += chunk
            text = data.decode(errors="ignore")
            for marker in markers:
                if marker in text:
                    return text
        except socket.timeout:
            break
    return data.decode(errors="ignore")

def safe_send(sock, msg):
    if not msg.endswith("\n"):
        msg += "\n"
    sock.sendall(msg.encode())
    time.sleep(0.3)  # allow server time to respond

# === Client logic ===
print("Connecting to server...")
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect((SERVER_HOST, SERVER_PORT))

try:
    # === Stage 1 ===
    banner = recv_until(sock, ["Enter secret word:"])
    print("=" * 50)
    print("STAGE 1 - SECRET WORD CHALLENGE")
    print("=" * 50)
    print(banner)

    # First wrong attempt
    print("[Attempt 1] Sending wrong secret...")
    safe_send(sock, WRONG_SECRET)
    response = recv_until(sock, ["Enter secret word:", "locked forever", "Stage 2"])
    print(response)

    # Second (correct) attempt
    print("[Attempt 2] Sending correct secret...")
    safe_send(sock, SECRET_WORD)
    stage1_out = recv_until(sock, ["Stage 2", "locked forever"])
    print(stage1_out)

    if "locked forever" in stage1_out:
        print("💀 Stage 1 failed.")
        sock.close()
        exit()

    # === Stage 2 ===
    print("=" * 50)
    print("STAGE 2 ")
    print("=" * 50)

    stage2_banner = recv_until(sock, ["Enter codeword:"])
    print(stage2_banner)

    # First wrong attempt
    print("[Attempt 1] Sending wrong codeword...")
    safe_send(sock, "bad_codeword")
    result = recv_until(sock, ["Enter codeword:", "flag", "shut"])
    print(result)

    # Second (correct) attempt
    print("[Attempt 2] Sending correct codeword...")
    safe_send(sock, CODEWORD)
    final = recv_until(sock, ["flag", "shut"])
    print(final)

finally:
    sock.close()