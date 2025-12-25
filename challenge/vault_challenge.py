#!/usr/bin/env python3
"""
server.py -- Vault challenge server (two-stage)

Place this file in: vault/challenge/server.py

Behavior:
  - Listens on 0.0.0.0:12345
  - Stage 1: prints SHA256(secret). Players must recover the secret word offline and send it.
  - Stage 2: if the secret is correct, sends the Beaufort ciphertext ONLY, then prompts
             players to submit the codeword found in the decrypted plaintext.
  - On correct codeword, prints the final flag.

Maintainer values (change if you want):
  SECRET_WORD  : boxentriq
  CIPHERTEXT    : Beaufort-encrypted line sent to players
  CODEWORD      : expected codeword (case-insensitive)
  FLAG          : final flag given to correct solvers
"""

import socket
import threading
import hashlib
import sys
import traceback

HOST = "0.0.0.0"
PORT = 12345

# -------------------- Challenge configuration --------------------
SECRET_WORD = "boxentriq"
SECRET_HASH = hashlib.sha256(SECRET_WORD.encode()).hexdigest()

# Stage 2 ciphertext (Beaufort encryption with key = SECRET_WORD).
# This is the only thing shown to players in Stage 2 (no extra explanatory text).
CIPHERTEXT = """Oab gzz hvcf vqa ilaqx jvtpv fm gzdzeqhcrtjd: awmjcwe bbveawgz, pzd wpsyin gimhtnv, tef dxttn vadt qjeprh dxeyigjrv. Adufj dpuj Sdlmovgwx tef OdntnLmnd qkk iqrpadwq omtfpz — pjxq mau vdo meztnfhnvx, ggfknijjm ixxrvodrebvpqab, rvn koiwkit axxxxlj fe anxof. Kvp ybmp vj ljby bsmaexjbnq, fxogr icdw xuk sajqqior, okb mzjxn zakzfqnvox. Zgelajgm fgex Ltnqqk, Tpyjgnrm, Akxkifap, TNX, xrk bfifq XFE jwnrotwtm uf lrcf qjkw lepwtvpqa.

Ndun xritzcnry zaldfgn gwkgjmfat miih laumdf: nnmdsjgy evxxzlglec, zhb thypaaexbem, dpnt dnvtm, ngo qjbxt iwlyewmw. X mfglxm jamjjq corcdt ljtpbmj vtcggjswxw exna rtbqq eq btek cihtnv. Xked b vjqc njnmj qjk n mjvx, wamtzx jp, phv xtvf yrs pokkni rtbkaxcgpz: dzxydaart idbdzmfb, Hiytwnw jwrwiooewzg, pria-lgehnjvk, bbu czqn-hqjku dwzye lnxva ncn eyjkklftg qgtdmm.

Jwyedy qjkw adufrge: tjtav xn sgwup zwqqd Igumdv yzxppub, roxncxlj cntmigewsp pbmzef, eaq qoiql fwbege ouomtjgle yxxcawb. Figx mqecinvkxw sqw fybmkw — exna jq cok jz umn dqjvtmu xrky ia uajenv woltnvarvntbr. Ujpc pjx wiwwly ul zugwzbjps bdpjj, rnxmaxxlj bfifq sprv, tef mofjg gfv eqzh fqcynf otzqaw fcedj o kar xrk cw vqwajjvk.

iht czqn <p00fj_4xt_4iv0hn_4xubqf_njhnwpxx_exfb>"""

# Codeword expected from the player after they decrypt; case-insensitive comparison.
CODEWORD = "t00ls_4re_4ws0me_4always_remember_this"

# Final flag returned on success
FLAG = "nexus{s3cur3_c0mp4rtm3nt_4cc3ss_gr4nt3d}"
# -----------------------------------------------------------------
BANNER = """
╔═════════════════════════════════════════════════════════════╗
 ║                                                              ║
 ║      ███╗   ██╗███████╗██╗  ██╗██╗   ██╗███████╗              ║
 ║      ████╗  ██║██╔════╝╚██╗██╔╝██║   ██║██╔════╝              ║
 ║      ██╔██╗ ██║█████╗   ╚███╔╝ ██║   ██║███████╗              ║
 ║      ██║╚██╗██║██╔══╝   ██╔██╗ ██║   ██║╚════██║              ║
 ║      ██║ ╚████║███████╗██╔╝ ██╗╚██████╔╝███████║              ║
 ║      ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝              ║
 ║                                                               ║
 ║      ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗                 ║
 ║      ██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝                 ║
 ║      ██║   ██║███████║██║   ██║██║     ██║                    ║
 ║      ██║   ██║██╔══██║██║   ██║██║     ██║                    ║
 ║      ╚██████╔╝██║  ██║╚██████╔╝███████╗██║                    ║
 ║       ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝                    ║
 ║                                                               ║
 ║                                                    D4__di's   ║
 ║                                                               ║
  ╚═══════════════════════════════════════════════════════════════╝
"""
WELCOME = "Welcome to the Vault.\n\nStage 1: recover the secret whose shown below.\n\n"
STAGE1_PROMPT = f"secret = {SECRET_HASH}\n\nEnter secret word: "

# Safe send helper (handles broken pipes)
def safe_send(conn, text: str):
    try:
        conn.sendall(text.encode())
    except Exception:
        # ignore send errors (client disconnected)
        pass

import hashlib
import traceback
import time

def handle_client(conn, addr):
    try:
        safe_send(conn, BANNER + "\n")
        safe_send(conn, WELCOME)

        # === Stage 1 ===
        stage1_complete = False
        max_attempts_stage1 = 3

        for attempt in range(1, max_attempts_stage1 + 1):
            safe_send(conn, f"secret = {SECRET_HASH}\n\n")
            safe_send(conn, f"Attempt {attempt}/{max_attempts_stage1} - Enter secret word: ")

            data = conn.recv(1024)
            if not data:
                return

            guess = data.strip().decode(errors="ignore")

            if hashlib.sha256(guess.encode()).hexdigest() == SECRET_HASH:
                stage1_complete = True
                safe_send(conn, "\n✅ Correct! Moving to Stage 2...\n\n")
                # Small delay before next stage (important for sync)
                time.sleep(0.8)
                break
            else:
                if attempt < max_attempts_stage1:
                    safe_send(conn, f"\n❌ Incorrect. {max_attempts_stage1 - attempt} attempt(s) remaining.\n\n")
                else:
                    safe_send(conn, "\n💀 Maximum attempts reached! The vault remains locked forever.\n")
                    time.sleep(0.5)
                    return  # Stop completely if failed Stage 1

        # === Stage 2 ===
        if stage1_complete:
            safe_send(conn, "Stage 2: Decrypt the following  ciphertext:\n\n")
            safe_send(conn, CIPHERTEXT + "\n\n")
            time.sleep(0.5)  # Give client time to show the ciphertext

            max_attempts_stage2 = 3
            for attempt in range(1, max_attempts_stage2 + 1):
                safe_send(conn, f"Attempt {attempt}/{max_attempts_stage2} - Enter codeword: ")

                data2 = conn.recv(1024)
                if not data2:
                    return

                code = data2.strip().decode(errors="ignore")

                if code.strip().lower() == CODEWORD.lower():
                    safe_send(conn, "\n🎉 Correct! Here is your flag:\n")
                    safe_send(conn, FLAG + "\n")
                    time.sleep(0.5)
                    return
                else:
                    if attempt < max_attempts_stage2:
                        safe_send(conn, f"\n❌ Incorrect codeword. {max_attempts_stage2 - attempt} attempt(s) remaining.\n\n")
                    else:
                        safe_send(conn, "\n💀 Maximum attempts reached! The vault slams shut.\n")
                        time.sleep(0.5)
                        return

    except Exception:
        print(f"[!] Exception while handling client {addr}")
        traceback.print_exc()
    finally:
        try:
            conn.close()
        except Exception:
            pass




def main():
    print(f"[+] Vault server starting on {HOST}:{PORT}")
    print("[+] Press Ctrl-C to stop.")
    
    # FIX: Changed AOF_INET to AF_INET
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        s.bind((HOST, PORT))
    except OSError as e:
        print(f"[!] Failed to bind socket: {e}")
        return

    s.listen(8)
    print(f"[*] Server is running and waiting for connections...")
    
    try:
        while True:
            conn, addr = s.accept()
            print(f"[*] Connection from {addr}")
            
            # Start a new thread for each client
            client_thread = threading.Thread(target=handle_client, args=(conn, addr))
            client_thread.daemon = True
            client_thread.start()
            
    except KeyboardInterrupt:
        print("\n[+] Shutting down server.")
    finally:
        s.close()
if __name__ == "__main__":
    main()