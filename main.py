#!/usr/bin/env python3
"""
Volledig werkend SIP-device: registratie, inkomende gesprekken en BYE-afhandeling.
"""
import sys
import argparse
import socket
import time
import uuid
import hashlib
import re
import signal
import threading

# --- Globale variabelen ---
sock = None
local_ip = ""
local_port = 0
server_addr = None  # Wordt gevuld door de command-line argumenten
is_registered = False
in_call = False

# --- Algemene Instellingen ---
EXPIRES = 180
KEEPALIVE = 30
RTP_PORT = 4000
CRLF = "\r\n"

# --- SIP-gegevens (worden doorgegeven via command-line arguments) ---
SERVER = ""
PORT = 0
USER = ""
AUTH_ID = ""
PASSWORD = ""
DOMAIN = ""


# Hulpfuncties voor SIP-berichten
def md5_hex(s):
    return hashlib.md5(s.encode()).hexdigest()


def gen_branch():
    return "z9hG4bK" + uuid.uuid4().hex


def gen_tag():
    return uuid.uuid4().hex[:10]


def gen_callid():
    return uuid.uuid4().hex


def get_local_ip():
    """Vindt het lokale IP-adres dat wordt gebruikt voor uitgaande verbindingen."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


def parse_headers(resp):
    hdrs = {}
    lines = resp.split(CRLF)
    if not lines:
        return hdrs
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return hdrs


def parse_authenticate(hval):
    params = {}
    m = re.search(r"Digest (.*)", hval, re.IGNORECASE)
    if m:
        for kv in re.findall(r'(\w+)=(".*?"|[^,]+)', m.group(1)):
            k, v = kv
            params[k.lower()] = v.strip('"')
    return params


def build_auth_response(method, uri, auth_params):
    realm = auth_params.get("realm", "")
    nonce = auth_params.get("nonce", "")
    ha1 = md5_hex(f"{AUTH_ID}:{realm}:{PASSWORD}")
    ha2 = md5_hex(f"{method}:{uri}")
    response = md5_hex(f"{ha1}:{nonce}:{ha2}")
    return f'Digest username="{AUTH_ID}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{response}", algorithm=MD5'


# --- SIP Luister Thread ---
def sip_listener():
    global in_call
    while True:
        try:
            data, addr = sock.recvfrom(65535)
            msg = data.decode(errors="ignore")

            if not msg:
                continue

            first_line = msg.split(CRLF)[0]
            print(f"\n<-- Inkomend bericht van {addr}:\n{first_line}")

            if msg.startswith("INVITE"):
                print("📞 Inkomend gesprek gedetecteerd!")
                in_call = True
                handle_invite(msg, addr)

            elif msg.startswith("ACK"):
                print("✅ Gesprek bevestigd (ACK ontvangen).")

            elif msg.startswith("BYE"):
                print("👋 Beller heeft opgehangen (BYE ontvangen).")
                handle_bye(msg, addr)
                in_call = False

        except socket.timeout:
            pass
        except Exception as e:
            if sock and sock._closed:
                break
            print(f"⚠️ Onverwachte fout in listener: {e}")


# --- SIP Acties ---
def handle_invite(msg, addr):
    headers = parse_headers(msg)
    call_id = headers.get("call-id", "")
    from_hdr = headers.get("from", "")
    to_hdr = headers.get("to", "")
    via_hdr = headers.get("via", "")
    cseq_match = re.search(r"CSeq: (\d+) INVITE", msg, re.IGNORECASE)
    cseq = cseq_match.group(1) if cseq_match else "1"

    resp_180 = [
        "SIP/2.0 180 Ringing",
        f"Via: {via_hdr}",
        f"To: {to_hdr}",
        f"From: {from_hdr}",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} INVITE",
        "Content-Length: 0",
        "",
    ]
    sock.sendto((CRLF.join(resp_180) + CRLF).encode(), addr)
    print("--> '180 Ringing' verzonden.")
    time.sleep(0.5)

    to_tag = gen_tag()
    sdp_body = CRLF.join(
        [
            "v=0",
            f"o=- {int(time.time())} {int(time.time())} IN IP4 {local_ip}",
            "s=Python SIP Call",
            f"c=IN IP4 {local_ip}",
            "t=0 0",
            f"m=audio {RTP_PORT} RTP/AVP 0",
            "a=rtpmap:0 PCMU/8000",
        ]
    )

    resp_200 = [
        "SIP/2.0 200 OK",
        f"Via: {via_hdr}",
        f"To: {to_hdr};tag={to_tag}",
        f"From: {from_hdr}",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} INVITE",
        f"Contact: <sip:{USER}@{local_ip}:{local_port}>",
        "Content-Type: application/sdp",
        f"Content-Length: {len(sdp_body)}",
        "",
        sdp_body,
    ]
    sock.sendto((CRLF.join(resp_200)).encode(), addr)
    print("--> '200 OK' met SDP verzonden. Gesprek is nu actief!")


def handle_bye(msg, addr):
    headers = parse_headers(msg)
    call_id = headers.get("call-id", "")
    from_hdr = headers.get("from", "")
    to_hdr = headers.get("to", "")
    via_hdr = headers.get("via", "")
    cseq_match = re.search(r"CSeq: (\d+) BYE", msg, re.IGNORECASE)
    cseq = cseq_match.group(1) if cseq_match else "1"

    resp_200 = [
        "SIP/2.0 200 OK",
        f"Via: {via_hdr}",
        f"To: {to_hdr}",
        f"From: {from_hdr}",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} BYE",
        "Content-Length: 0",
        "",
    ]
    sock.sendto((CRLF.join(resp_200) + CRLF).encode(), addr)
    print("--> '200 OK' voor BYE verzonden. Gesprek beëindigd.")


# --- Registratie Proces ---
def build_register_msg(
    cseq,
    from_tag,
    call_id,
    authorization=None,
    proxy_authorization=None,
    expires=EXPIRES,
):
    uri = f"sip:{DOMAIN}"
    branch = gen_branch()
    msg = [
        f"REGISTER {uri} SIP/2.0",
        f"Via: SIP/2.0/UDP {local_ip}:{local_port};branch={branch};rport",
        "Max-Forwards: 70",
        f"From: <sip:{USER}@{DOMAIN}>;tag={from_tag}",
        f"To: <sip:{USER}@{DOMAIN}>",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} REGISTER",
        f"Contact: <sip:{USER}@{local_ip}:{local_port}>",
        f"Expires: {expires}",
        "User-Agent: pydialer/v1.0",
        "Content-Length: 0",
    ]
    if authorization:
        msg.append(f"Authorization: {authorization}")
    if proxy_authorization:
        msg.append(f"Proxy-Authorization: {proxy_authorization}")
    return CRLF.join(msg) + CRLF * 2


def register():
    global is_registered
    print("🚀 Registratieproces starten...")
    cseq = 1
    from_tag = gen_tag()
    call_id = gen_callid()

    msg1 = build_register_msg(cseq, from_tag, call_id)
    sock.sendto(msg1.encode(), server_addr)

    try:
        resp1, _ = sock.recvfrom(65535)
        resp1_decoded = resp1.decode()
    except socket.timeout:
        print("❌ Fout: Timeout bij eerste REGISTER. Controleer server en poort.")
        return None

    if "401 Unauthorized" in resp1_decoded:
        print("🔒 '401 Unauthorized' ontvangen, authenticatie vereist.")
        auth_header_key = "www-authenticate"
        use_proxy_auth = False
    elif "407 Proxy Authentication Required" in resp1_decoded:
        print(
            "🔒 '407 Proxy Authentication Required' ontvangen, proxy-authenticatie vereist."
        )
        auth_header_key = "proxy-authenticate"
        use_proxy_auth = True
    else:
        print(f"🤔 Onverwacht antwoord op eerste REGISTER:\n{resp1_decoded}")
        return None

    headers = parse_headers(resp1_decoded)
    auth_params = parse_authenticate(headers.get(auth_header_key, ""))

    cseq += 1
    uri = f"sip:{DOMAIN}"
    auth_response = build_auth_response("REGISTER", uri, auth_params)

    auth_arg = auth_response if not use_proxy_auth else None
    proxy_auth_arg = auth_response if use_proxy_auth else None

    msg2 = build_register_msg(
        cseq,
        from_tag,
        call_id,
        authorization=auth_arg,
        proxy_authorization=proxy_auth_arg,
    )
    sock.sendto(msg2.encode(), server_addr)

    try:
        resp2, _ = sock.recvfrom(65535)
        resp2_decoded = resp2.decode()
    except socket.timeout:
        print("❌ Fout: Timeout bij tweede REGISTER.")
        return None

    if "200 OK" in resp2_decoded:
        print("✅ Registratie succesvol!")
        is_registered = True
        return {
            "cseq": cseq,
            "from_tag": from_tag,
            "call_id": call_id,
            "auth": auth_arg,
            "proxy_auth": proxy_auth_arg,
        }
    else:
        print(f"❌ Registratie mislukt na authenticatiepoging:\n{resp2_decoded}")
        return None


def unregister_and_exit(*args):
    print("\n⏹ Programma stoppen, registratie ongedaan maken...")
    if is_registered and reg_details:
        cseq = reg_details["cseq"] + 1
        msg = build_register_msg(
            cseq,
            reg_details["from_tag"],
            reg_details["call_id"],
            reg_details["auth"],
            reg_details["proxy_auth"],
            expires=0,
        )
        sock.sendto(msg.encode(), server_addr)
        print("--> Unregister bericht verzonden.")
        time.sleep(0.5)

    if sock:
        sock.close()

    print("👋 Tot ziens!")
    sys.exit(0)


# --- Hoofdprogramma ---
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="SIP Client met command-line arguments."
    )
    parser.add_argument(
        "-s", "--server", type=str, required=True, help="SIP server adres of hostnaam."
    )
    parser.add_argument(
        "-p",
        "--port",
        type=int,
        default=5060,
        help="SIP server poort (standaard: 5060).",
    )
    parser.add_argument(
        "-u", "--user", type=str, required=True, help="Extensienummer (gebruikersnaam)."
    )
    parser.add_argument(
        "-a", "--auth_id", type=str, required=True, help="Authenticatie ID."
    )
    parser.add_argument("-w", "--password", type=str, required=True, help="Wachtwoord.")
    parser.add_argument(
        "-d", "--domain", type=str, required=True, help="Domein voor SIP registratie."
    )

    args = parser.parse_args()

    # Wijs de waarden van de argumenten toe aan de globale variabelen
    SERVER = args.server
    PORT = args.port
    USER = args.user
    AUTH_ID = args.auth_id
    PASSWORD = args.password
    DOMAIN = args.domain

    server_addr = (SERVER, PORT)

    local_ip = get_local_ip()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((local_ip, 0))
    local_port = sock.getsockname()[1]
    sock.settimeout(10)

    print(f"💻 SIP client draait op {local_ip}:{local_port}")

    signal.signal(signal.SIGINT, unregister_and_exit)
    signal.signal(signal.SIGTERM, unregister_and_exit)

    reg_details = register()

    if reg_details:
        listener_thread = threading.Thread(target=sip_listener, daemon=True)
        listener_thread.start()

        next_reregister_time = time.time() + (EXPIRES * 0.8)
        next_keepalive_time = time.time() + KEEPALIVE

        while True:
            now = time.time()
            if now >= next_reregister_time:
                print("🔄 Tijd om opnieuw te registreren...")
                reg_details["cseq"] += 1
                msg = build_register_msg(
                    reg_details["cseq"],
                    reg_details["from_tag"],
                    reg_details["call_id"],
                    reg_details["auth"],
                    reg_details["proxy_auth"],
                )
                sock.sendto(msg.encode(), server_addr)
                next_reregister_time = now + (EXPIRES * 0.8)

            if now >= next_keepalive_time and not in_call:
                sock.sendto(CRLF.encode(), server_addr)
                next_keepalive_time = now + KEEPALIVE

            time.sleep(1)
    else:
        print("Programma wordt afgesloten omdat registratie is mislukt.")
        sock.close()
        sys.exit(1)
