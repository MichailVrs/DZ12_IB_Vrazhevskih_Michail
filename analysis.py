"""Домашняя работа № 12. Анализ учебного дампа dhcp.pcapng."""

from datetime import datetime, timezone
from pathlib import Path
from shutil import which

import matplotlib.pyplot as plt
import pandas as pd
import pyshark

BASE = Path(__file__).resolve().parent
PCAP = BASE / "dhcp.pcapng"
OUT = BASE / "results"
OUT.mkdir(exist_ok=True)

# Если TShark установлен в другом месте, здесь можно указать полный путь.
TSHARK = which("tshark")
if not TSHARK and Path("D:/Wireshark/tshark.exe").is_file():
    TSHARK = "D:/Wireshark/tshark.exe"

# 1. Загрузка пакетов
def read_packets(path, loop=None):
    cap = pyshark.FileCapture(
        str(path), tshark_path=TSHARK, keep_packets=False,
        eventloop=loop, custom_parameters=["-n"]  # оставляем IP в числовом виде
    )
    try:
        return list(cap)
    finally:
        cap.close()


# 2. Извлечение полей
DHCP_TYPES = {"1": "Discover", "2": "Offer", "3": "Request", "5": "ACK", "6": "NAK"}


def extract(packets):
    events = []
    queries = []
    for packet in packets:
        ip = getattr(packet, "ip", None) or getattr(packet, "ipv6", None)
        transport = getattr(packet, "udp", None) or getattr(packet, "tcp", None)
        time = datetime.fromtimestamp(float(packet.sniff_timestamp), timezone.utc)
        row = {
            "frame": int(packet.number),
            "time_utc": time,
            "protocol": packet.highest_layer,
            "src_ip": str(getattr(ip, "src", "")),
            "src_port": str(getattr(transport, "srcport", "")),
            "dst_ip": str(getattr(ip, "dst", "")),
            "dst_port": str(getattr(transport, "dstport", "")),
        }

        # В ответах DNS тоже бывает имя домена. Отбираем только запросы.
        if "DNS" in packet and str(getattr(packet.dns, "flags_response", "")).lower() in ("0", "false"):
            queries.append({
                "time_utc": time,
                "src_ip": row["src_ip"],
                "dst_ip": row["dst_ip"],
                "domain": str(getattr(packet.dns, "qry_name", "")).lower()
            })

        if "DHCP" in packet:
            dhcp = packet.dhcp
            code = str(getattr(dhcp, "option_dhcp", ""))
            row["message"] = DHCP_TYPES.get(code, code)
            row["xid"] = str(dhcp.id)
            row["client_mac"] = str(dhcp.hw_mac_addr)
            row["requested_ip"] = str(getattr(dhcp, "option_requested_ip_address", ""))
            row["your_ip"] = str(dhcp.ip_your)
            row["server_id"] = str(getattr(dhcp, "option_dhcp_server_id", ""))
            row["lease_s"] = str(getattr(dhcp, "option_ip_address_lease_time", ""))
            row["mask"] = str(getattr(dhcp, "option_subnet_mask", ""))
        events.append(row)

    # Явные заголовки сохраняют структуру таблицы даже при нуле запросов.
    dns = pd.DataFrame(queries, columns=["time_utc", "src_ip", "dst_ip", "domain"])
    return pd.DataFrame(events), dns


# 3. Анализ и сохранение
def summarize(events, dns):
    if events.empty:
        raise ValueError("В дампе нет пакетов.")
    delta = events["time_utc"] - events["time_utc"].iloc[0]
    events["ms"] = (delta.dt.total_seconds() * 1000).round(3)
    print(f"Пакетов в дампе — {len(events)}. DNS-запросов — {len(dns)}.")
    print("IP-адреса отправителей и получателей")
    print(sorted((set(events.src_ip) | set(events.dst_ip)) - {""}))
    if dns.empty:
        print("Имен доменов для частотного анализа нет.")
    else:
        print(dns["domain"].value_counts().head(10))

    events.to_csv(OUT / "packets.csv", index=False, encoding="utf-8-sig")
    dns.to_csv(OUT / "dns.csv", index=False, encoding="utf-8-sig")
    dhcp = events[events["protocol"] == "DHCP"]
    if not dhcp.empty:
        print(dhcp[["frame", "ms", "message", "src_ip", "dst_ip", "xid"]].to_string(index=False))
    return dhcp


# 4. Диаграмма обмена
def plot_dhcp(dhcp):
    if dhcp.empty:
        print("Нет сообщений DHCP для диаграммы.")
        return
    navy, blue, teal = "#172F48", "#235EB0", "#007669"
    labels = {"Discover": "Поиск сервера", "Offer": "Предложение адреса",
              "Request": "Запрос адреса", "ACK": "Подтверждение аренды"}
    fig, ax = plt.subplots(figsize=(10, 2.1 + 1.07 * len(dhcp)))
    ax.set(xlim=(0, 10), ylim=(len(dhcp) + 0.1, -1.35))
    ax.axis("off")
    ax.text(0.1, -1.04, "Как клиент получил IP-адрес", fontsize=20, color=navy, weight="bold")
    for x, name in [(0.8, "Время, мс"), (2.6, "Клиент  ·  UDP 68"), (8.5, "Сервер  ·  UDP 67")]:
        ax.text(x, -0.46, name, ha="center", color=navy, weight="bold", fontsize=11)
    ax.vlines([2.6, 8.5], -0.25, len(dhcp) - 0.1, color="#CBDAE4", linestyles="--")
    for i, row in enumerate(dhcp.itertuples()):
        y = i + 0.39
        start, end, color = (2.6, 8.5, blue) if row.src_port == "68" else (8.5, 2.6, teal)
        ax.text(0.8, y, f"{row.ms:.3f}".replace(".", ","), ha="center", va="center",
                fontsize=12, color=navy, family="DejaVu Sans Mono")
        ax.plot(start, y, "o", color=color, markersize=7)
        ax.annotate("", (end, y), (start, y),
                    arrowprops=dict(arrowstyle="-|>", color=color, lw=2, mutation_scale=17))
        title = row.message + "   ·   " + labels.get(row.message, "DHCP")
        ax.text(5.55, y - 0.13, title, ha="center", fontsize=12, weight="bold", color=color)
        ax.text(5.55, y + 0.26, f"{row.src_ip}  →  {row.dst_ip}",
                ha="center", fontsize=10, color=navy)
    fig.savefig(OUT / "dhcp.png", dpi=160, bbox_inches="tight", pad_inches=0.25)
    plt.close(fig)


if __name__ == "__main__":
    packets = read_packets(PCAP)
    events, dns = extract(packets)
    dhcp = summarize(events, dns)
    plot_dhcp(dhcp)
