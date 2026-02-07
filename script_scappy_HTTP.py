from scapy.all import sniff

def show(pkt):
    if not pkt.haslayer("Raw"):
        return

    data = bytes(pkt["Raw"].load)

    # Ищем внутри payload, а не только в начале
    for marker in (b"GET ", b"POST ", b"HTTP/1.0", b"HTTP/1.1"):
        pos = data.find(marker)
        if pos != -1:
            print("\n--- HTTP piece ---")
            print(data[pos:pos+600].decode("iso-8859-1", errors="replace"))
            break


print("Сниффим Gruyere. Остановить: Ctrl+C")
sniff(iface="eth0", filter="tcp port 80", prn=show, store=False)
