"""
Correctif pour cicflowmeter 0.4.0 (Python) : HybridShield

Problème : cicflowmeter Python mesure les longueurs de paquets sur la TRAME ENTIÈRE (en-têtes compris),
alors que CIC-IDS2017 mesure seulement les DONNÉES UTILES (payload). Un SYN, un RST ou un SYN-ACK sans
données vaut 0 en CIC-IDS2017 et ~54-60 avec cicflowmeter Python. Les modèles entraînés sur CIC-IDS2017
voient alors un trafic complètement différent.

Utilisation : `import cfm_patch` AVANT de créer la session de flux (conversion de PCAP ET capteur temps réel).

Corrige : Fwd/Bwd Packet Length (max/min/mean/std), Total Length of Fwd/Bwd Packet, Packet Length *, Average Packet
Size, Flow Bytes/s, Subflow Bytes, Fwd Act Data Pkts (le bourrage Ethernet n'est plus compté comme données).
Corrige aussi src_ip/dst_ip inversées (0.4.0/0.4.1), sans effet sur les features.
Limites connues NON corrigées (le modèle a été entraîné avec elles, ne pas les corriger sans reconvertir les PCAP
et réentraîner) : 1er paquet de chaque flux compté deux fois (Total Fwd Packet +1, SYN Flag Count +1),
statistiques d'IAT à 0 quand il n'y a qu'un seul intervalle.
Down/Up Ratio n'est PAS modifié : CIC-IDS2017 (version 2021) garde des fractions (0.33, 0.5, 0.75, 1.0), comme cicflowmeter.
"""
from scapy.layers.inet import IP, TCP, UDP
from cicflowmeter.features.context import PacketDirection
from cicflowmeter.features.flow_bytes import FlowBytes
from cicflowmeter.features.packet_count import PacketCount
from cicflowmeter.features.packet_length import PacketLength
from cicflowmeter.flow import Flow
from importlib.metadata import version

_v = version("cicflowmeter")
if _v != "0.4.0":
    raise RuntimeError(f"cfm_patch prévu pour cicflowmeter 0.4.0, version installée : {_v}")
def payload_len(packet):
    """Octets de données TCP/UDP, calculés depuis les en-têtes IP (ignore le bourrage Ethernet des trames < 60 octets)."""
    if IP not in packet:
        return 0
    ip = packet[IP]
    total = ip.len if ip.len else len(bytes(ip))
    ihl = (ip.ihl or 5) * 4
    if TCP in packet:
        l4 = (packet[TCP].dataofs or 5) * 4
    elif UDP in packet:
        l4 = 8
    else:
        return 0
    return max(0, total - ihl - l4)


def _pkt_lengths(self, packet_direction=None):
    return [payload_len(p) for p, d in self.flow.packets
            if packet_direction is None or d == packet_direction]


def _get_bytes(self):
    return sum(payload_len(p) for p, _ in self.flow.packets)


def _get_bytes_sent(self):
    return sum(payload_len(p) for p, d in self.flow.packets if d == PacketDirection.FORWARD)


def _get_bytes_received(self):
    return sum(payload_len(p) for p, d in self.flow.packets if d == PacketDirection.REVERSE)


def _has_payload(self, packet_direction=None):
    return len([1 for p, d in self.flow.packets
                if (packet_direction is None or d == packet_direction) and payload_len(p) > 0])


PacketLength.get_packet_length = _pkt_lengths
FlowBytes.get_bytes = _get_bytes
FlowBytes.get_bytes_sent = _get_bytes_sent
FlowBytes.get_bytes_received = _get_bytes_received
PacketCount.has_payload = _has_payload
_flow_init = Flow.__init__


def _flow_init_src_first(self, packet, direction):
    """cicflowmeter 0.4.0/0.4.1 écrit src_ip/dst_ip inversées : src_ip doit être l'initiateur du flux
    (l'attaquant pour un scan), sinon le capteur bloquerait la mauvaise IP. Ne change aucune feature."""
    _flow_init(self, packet, direction)
    if IP in packet and self.src_ip != packet[IP].src:
        self.src_ip, self.dest_ip = self.dest_ip, self.src_ip


Flow.__init__ = _flow_init_src_first
PATCHED = True
