from scapy.all import sniff, IP, TCP, UDP, ICMP

def process_packet(packet):
    print("========== Packet Captured ==========")
    
    if IP in packet:
        print(f"Source IP      : {packet[IP].src}")
        print(f"Destination IP : {packet[IP].dst}")
        print(f"Protocol       : {packet[IP].proto}")

        if packet.haslayer(TCP):
            print("Layer          : TCP")
     
            print(f"Source Port    : {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")
        elif packet.haslayer(UDP):
            print("Layer          : UDP")
            print(f"Source Port    : {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")
        elif packet.haslayer(ICMP):
            print("Layer          : ICMP")
        else:
            print("Layer          : Other")
    else:
        print("Non-IP Packet")

    print("=====================================\n")

# Start sniffing packets
sniff(prn=process_packet, count=10)