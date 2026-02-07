import sys
import random

from scapy.layers.inet import IP, TCP
from scapy.packet import Raw
from scapy.sendrecv import sr1, send, sniff


def main():
    # --- Аргументы ---
    if len(sys.argv) < 2:
        print("Необходимо указать адрес назначения (домен или IP).")
        sys.exit(1)

    dest = sys.argv[1]

    # Пользовательский HTTP-запрос (если передан) или дефолт
    if len(sys.argv) > 2 and sys.argv[2] != "":
        getStr = sys.argv[2]
    else:
        # Лучше добавить Connection: close и User-Agent, чтобы сервер охотнее отвечал
        getStr = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {dest}\r\n"
            f"User-Agent: scapy-test\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        )

    # Кол-во попыток
    try:
        max_requests = int(sys.argv[3]) if len(sys.argv) > 3 else 10
    except ValueError:
        print("Максимальное количество запросов должно быть числом!")
        sys.exit(1)

    # Интерфейс для sniff (если не указан — sniff без iface)
    iface = sys.argv[4] if len(sys.argv) > 4 else None

    print(f"dest={dest}, max_requests={max_requests}, iface={iface or '(auto)'}")

    # --- Цикл ---
    counter = 0
    while counter < max_requests:
        # 1) Клиентский ephemeral port
        sport = random.randint(1025, 65535)

        # 2) SYN (добавим типовые options + случайный seq)
        isn = random.randint(0, 2**32 - 1)
        syn = IP(dst=dest) / TCP(
            sport=sport,
            dport=80,
            flags="S",
            seq=isn,
            options=[
                ("MSS", 1460),
                ("SAckOK", b""),
                ("Timestamp", (0, 0)),
                ("WScale", 7),
            ],
        )

        # Жёстко матчим SYN-ACK именно на наш sport
        syn_ack = sr1(
            syn,
            timeout=5,
            verbose=False,
            filter=f"tcp and src host {dest} and src port 80 and dst port {sport}",
        )

        if syn_ack is None or not syn_ack.haslayer(TCP):
            print(f"[{counter+1}] Нет SYN-ACK от {dest}.")
            counter += 1
            continue

        # Проверим, что это SYN+ACK (на всякий)
        if "S" not in str(syn_ack[TCP].flags) or "A" not in str(syn_ack[TCP].flags):
            print(f"[{counter+1}] Пришёл не SYN-ACK: {syn_ack.summary()}")
            counter += 1
            continue

        server_seq = syn_ack[TCP].seq
        client_seq = syn_ack[TCP].ack
        client_ack = server_seq + 1

        print(f"[{counter+1}] SYN sport={sport} -> SYN-ACK seq={server_seq} ack={client_seq}")

        # 3) ACK (завершаем handshake)
        ack_packet = IP(dst=dest) / TCP(
            sport=sport,
            dport=80,
            flags="A",
            seq=client_seq,
            ack=client_ack,
        )
        send(ack_packet, verbose=False)
        print("  -> ACK sent")

        # 4) HTTP (PSH,ACK + payload)
        http_packet = IP(dst=dest) / TCP(
            sport=sport,
            dport=80,
            flags="PA",
            seq=client_seq,
            ack=client_ack,
        ) / getStr

        send(http_packet, verbose=False)
        print("  -> HTTP sent (waiting for server data)")

        # 5) Сниффим ответы сервера на наш sport (ищем именно данные)
        pkts = sniff(
            timeout=2,
            iface=iface,
            filter=f"tcp and src host {dest} and src port 80 and dst port {sport}",
        )

        data_pkts = [p for p in pkts if p.haslayer(Raw)]
        if data_pkts:
            p = data_pkts[0]
            print("  <- DATA:", p.summary())
            # покажем начало тела
            print(p[Raw].load[:300])
        else:
            print(f"  <- DATA not seen. Captured={len(pkts)} packets.")
            for p in pkts[:5]:
                print("     ", p.summary())

        counter += 1


if __name__ == "__main__":
    main()

