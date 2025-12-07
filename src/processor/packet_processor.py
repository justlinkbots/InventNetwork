"""
Процессор пакетов для декодирования и фильтрации сетевых пакетов
Извлекает ключевую информацию из заголовков Ethernet, IP, TCP/UDP
"""

import logging
from typing import Dict, Optional, Tuple
from scapy.all import Ether, IP, IPv6, TCP, UDP, ARP, ICMP
from scapy.packet import Packet


class PacketProcessor:
    """Обрабатывает и извлекает информацию из сетевых пакетов"""
    
    def __init__(self):
        """Инициализация процессора пакетов"""
        self.logger = logging.getLogger(__name__)
        self.processed_count = 0
        self.filtered_count = 0
    
    def process_packet(self, packet: Packet) -> Optional[Dict]:
        """
        Обработка пакета и извлечение релевантной информации
        
        Аргументы:
            packet: Объект пакета Scapy
            
        Возвращает:
            Словарь с извлечённой информацией о пакете или None если отфильтрован
        """
        self.processed_count += 1
        
        try:
            # Извлечение базовой информации
            packet_info = {
                'timestamp': packet.time,
                'size': len(packet),
                'layers': []
            }
            
            # Обработка Ethernet слоя
            if packet.haslayer(Ether):
                eth_info = self._process_ethernet(packet[Ether])
                packet_info.update(eth_info)
                packet_info['layers'].append('Ethernet')
            
            # Обработка IP слоя (IPv4)
            if packet.haslayer(IP):
                ip_info = self._process_ip(packet[IP])
                packet_info.update(ip_info)
                packet_info['layers'].append('IP')
                
                # Обработка транспортного слоя
                if packet.haslayer(TCP):
                    tcp_info = self._process_tcp(packet[TCP])
                    packet_info.update(tcp_info)
                    packet_info['layers'].append('TCP')
                    
                elif packet.haslayer(UDP):
                    udp_info = self._process_udp(packet[UDP])
                    packet_info.update(udp_info)
                    packet_info['layers'].append('UDP')
                
                elif packet.haslayer(ICMP):
                    icmp_info = self._process_icmp(packet[ICMP])
                    packet_info.update(icmp_info)
                    packet_info['layers'].append('ICMP')
            
            # Обработка IPv6
            elif packet.haslayer(IPv6):
                ipv6_info = self._process_ipv6(packet[IPv6])
                packet_info.update(ipv6_info)
                packet_info['layers'].append('IPv6')
            
            # Обработка ARP
            elif packet.haslayer(ARP):
                arp_info = self._process_arp(packet[ARP])
                packet_info.update(arp_info)
                packet_info['layers'].append('ARP')
            
            # Фильтрация нежелательных пакетов
            if self._should_filter(packet_info):
                self.filtered_count += 1
                return None
            
            return packet_info
            
        except Exception as e:
            self.logger.error(f"Ошибка обработки пакета: {e}")
            return None
    
    def _process_ethernet(self, eth_layer: Ether) -> Dict:
        """Извлечение информации из Ethernet слоя"""
        return {
            'src_mac': eth_layer.src,
            'dst_mac': eth_layer.dst,
            'eth_type': eth_layer.type
        }
    
    def _process_ip(self, ip_layer: IP) -> Dict:
        """Извлечение информации из IPv4 слоя"""
        return {
            'src_ip': ip_layer.src,
            'dst_ip': ip_layer.dst,
            'protocol': ip_layer.proto,
            'ttl': ip_layer.ttl,
            'ip_len': ip_layer.len,
            'ip_id': ip_layer.id,
            'flags': ip_layer.flags,
            'version': 4
        }
    
    def _process_ipv6(self, ipv6_layer: IPv6) -> Dict:
        """Извлечение информации из IPv6 слоя"""
        return {
            'src_ip': ipv6_layer.src,
            'dst_ip': ipv6_layer.dst,
            'protocol': ipv6_layer.nh,
            'ttl': ipv6_layer.hlim,
            'version': 6
        }
    
    def _process_tcp(self, tcp_layer: TCP) -> Dict:
        """Извлечение информации из TCP слоя"""
        return {
            'src_port': tcp_layer.sport,
            'dst_port': tcp_layer.dport,
            'transport': 'TCP',
            'tcp_flags': tcp_layer.flags,
            'tcp_seq': tcp_layer.seq,
            'tcp_ack': tcp_layer.ack,
            'tcp_window': tcp_layer.window,
            'tcp_options': tcp_layer.options
        }
    
    def _process_udp(self, udp_layer: UDP) -> Dict:
        """Извлечение информации из UDP слоя"""
        return {
            'src_port': udp_layer.sport,
            'dst_port': udp_layer.dport,
            'transport': 'UDP',
            'udp_len': udp_layer.len
        }
    
    def _process_icmp(self, icmp_layer: ICMP) -> Dict:
        """Извлечение информации из ICMP слоя"""
        return {
            'transport': 'ICMP',
            'icmp_type': icmp_layer.type,
            'icmp_code': icmp_layer.code
        }
    
    def _process_arp(self, arp_layer: ARP) -> Dict:
        """Извлечение информации из ARP слоя"""
        return {
            'protocol': 'ARP',
            'arp_op': arp_layer.op,
            'src_ip': arp_layer.psrc,
            'dst_ip': arp_layer.pdst,
            'src_mac': arp_layer.hwsrc,
            'dst_mac': arp_layer.hwdst
        }
    
    def _should_filter(self, packet_info: Dict) -> bool:
        """
        Определение необходимости фильтрации пакета
        
        Аргументы:
            packet_info: Извлечённая информация о пакете
            
        Возвращает:
            True если пакет должен быть отфильтрован, иначе False
        """
        # Фильтрация широковещательных/многоадресных MAC адресов
        if 'dst_mac' in packet_info:
            dst_mac = packet_info['dst_mac']
            if dst_mac == 'ff:ff:ff:ff:ff:ff':  # Широковещательный
                return True
            if dst_mac.startswith('01:00:5e'):  # IPv4 многоадресный
                return True
            if dst_mac.startswith('33:33'):  # IPv6 многоадресный
                return True
        
        # Фильтрация многоадресных IP адресов
        if 'dst_ip' in packet_info:
            dst_ip = packet_info['dst_ip']
            if dst_ip.startswith('224.') or dst_ip.startswith('ff'):  # Многоадресный
                return True
        
        # Оставить все остальные пакеты
        return False
    
    def extract_os_fingerprint_data(self, packet_info: Dict) -> Optional[Dict]:
        """
        Извлечение данных полезных для определения ОС
        
        Аргументы:
            packet_info: Обработанная информация о пакете
            
        Возвращает:
            Словарь с данными для определения ОС
        """
        if 'ttl' not in packet_info or 'transport' not in packet_info:
            return None
        
        fingerprint = {
            'ttl': packet_info.get('ttl'),
            'ip_id': packet_info.get('ip_id'),
        }
        
        # TCP-специфичные данные для определения ОС
        if packet_info.get('transport') == 'TCP':
            fingerprint.update({
                'tcp_window': packet_info.get('tcp_window'),
                'tcp_options': packet_info.get('tcp_options', []),
                'tcp_flags': packet_info.get('tcp_flags')
            })
        
        return fingerprint
    
    def get_statistics(self) -> Dict:
        """
        Получение статистики процессора
        
        Возвращает:
            Словарь со статистикой обработки
        """
        return {
            'processed_count': self.processed_count,
            'filtered_count': self.filtered_count,
            'passed_count': self.processed_count - self.filtered_count
        }
    
    @staticmethod
    def get_protocol_name(protocol_number: int) -> str:
        """
        Преобразование номера протокола в имя
        
        Аргументы:
            protocol_number: Номер IP протокола
            
        Возвращает:
            Имя протокола
        """
        protocols = {
            1: 'ICMP',
            6: 'TCP',
            17: 'UDP',
            41: 'IPv6',
            47: 'GRE',
            50: 'ESP',
            51: 'AH',
            58: 'ICMPv6',
            89: 'OSPF',
            132: 'SCTP'
        }
        return protocols.get(protocol_number, f'Неизвестно({protocol_number})')