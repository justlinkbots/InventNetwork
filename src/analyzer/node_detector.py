"""
Детектор узлов для идентификации и отслеживания сетевых устройств
Обнаруживает уникальные пары IP-MAC и ведёт инвентаризацию узлов
"""

import logging
from typing import Dict, Optional, Set
from datetime import datetime


class NodeDetector:
    """Обнаруживает и отслеживает сетевые узлы"""
    
    def __init__(self, database):
        """
        Инициализация детектора узлов
        
        Аргументы:
            database: Экземпляр InventoryDatabase
        """
        self.db = database
        self.logger = logging.getLogger(__name__)
        
        # Кэш для отслеживания известных узлов (IP -> MAC соответствие)
        self.known_nodes: Dict[str, str] = {}
        
        # Множество IP, увиденных в текущей сессии
        self.active_ips: Set[str] = set()
        
        # Статистика
        self.new_nodes_detected = 0
        self.total_packets_processed = 0
    
    def process_packet(self, packet_info: Dict) -> Optional[int]:
        """
        Обработка пакета для обнаружения узлов
        
        Аргументы:
            packet_info: Обработанная информация о пакете
            
        Возвращает:
            ID узла, если узел был обнаружен/обновлён, иначе None
        """
        self.total_packets_processed += 1
        
        # Извлечение IP и MAC адресов
        src_ip = packet_info.get('src_ip')
        src_mac = packet_info.get('src_mac')
        dst_ip = packet_info.get('dst_ip')
        dst_mac = packet_info.get('dst_mac')
        
        node_id = None
        
        # Обработка исходного узла
        if src_ip and self._is_valid_ip(src_ip):
            node_id = self._detect_node(src_ip, src_mac)
            self.active_ips.add(src_ip)
        
        # Обработка узла назначения (если это не широковещательный/многоадресный)
        if dst_ip and self._is_valid_ip(dst_ip) and not self._is_special_ip(dst_ip):
            dest_node_id = self._detect_node(dst_ip, dst_mac)
            self.active_ips.add(dst_ip)
            
            # Возврат ID исходного узла как основного
            if node_id is None:
                node_id = dest_node_id
        
        return node_id
    
    def _detect_node(self, ip: str, mac: str = None) -> Optional[int]:
        """
        Обнаружение или обновление сетевого узла
        
        Аргументы:
            ip: IP адрес
            mac: MAC адрес (опционально)
            
        Возвращает:
            ID узла
        """
        try:
            # Проверка, является ли это новым узлом
            is_new = ip not in self.known_nodes
            
            # Добавление или обновление узла в базе данных
            node_id = self.db.add_or_update_node(
                ip=ip,
                mac=mac
            )
            
            # Обновление кэша
            if mac:
                self.known_nodes[ip] = mac
            elif ip not in self.known_nodes:
                self.known_nodes[ip] = "неизвестен"
            
            # Отслеживание новых узлов
            if is_new and node_id > 0:
                self.new_nodes_detected += 1
                self.logger.info(f"Обнаружен новый узел: {ip}" + (f" ({mac})" if mac else ""))
            
            return node_id
            
        except Exception as e:
            self.logger.error(f"Ошибка обнаружения узла {ip}: {e}")
            return None
    
    def _is_valid_ip(self, ip: str) -> bool:
        """
        Проверка валидности IP адреса для отслеживания
        
        Аргументы:
            ip: IP адрес
            
        Возвращает:
            True если валиден, иначе False
        """
        if not ip:
            return False
        
        # Фильтрация невалидных IP
        if ip == '0.0.0.0' or ip == '255.255.255.255':
            return False
        
        # Фильтрация link-local адресов (169.254.x.x)
        if ip.startswith('169.254.'):
            return False
        
        return True
    
    def _is_special_ip(self, ip: str) -> bool:
        """
        Проверка, является ли IP широковещательным/многоадресным
        
        Аргументы:
            ip: IP адрес
            
        Возвращает:
            True если специальный адрес, иначе False
        """
        # Широковещательный
        if ip.endswith('.255'):
            return True
        
        # Многоадресный (224.0.0.0 - 239.255.255.255)
        if ip.startswith('224.') or ip.startswith('239.'):
            return True
        
        return False
    
    def get_node_by_ip(self, ip: str) -> Optional[Dict]:
        """
        Получение информации об узле по IP адресу
        
        Аргументы:
            ip: IP адрес
            
        Возвращает:
            Словарь с информацией об узле
        """
        return self.db.get_node_by_ip(ip)
    
    def get_all_nodes(self, active_only: bool = True) -> list:
        """
        Получение всех обнаруженных узлов
        
        Аргументы:
            active_only: Возвращать только активные узлы
            
        Возвращает:
            Список словарей узлов
        """
        return self.db.get_all_nodes(active_only=active_only)
    
    def mark_inactive_nodes(self, timeout_seconds: int = 300):
        """
        Помечение узлов как неактивных, если не были замечены недавно
        
        Аргументы:
            timeout_seconds: Таймаут в секундах
        """
        self.db.mark_inactive_nodes(timeout_seconds)
    
    def get_statistics(self) -> Dict:
        """
        Получение статистики детектора
        
        Возвращает:
            Словарь со статистикой
        """
        return {
            'new_nodes_detected': self.new_nodes_detected,
            'total_known_nodes': len(self.known_nodes),
            'active_ips_current_session': len(self.active_ips),
            'total_packets_processed': self.total_packets_processed
        }
    
    def is_local_ip(self, ip: str) -> bool:
        """
        Проверка, является ли IP частным/локальным
        
        Аргументы:
            ip: IP адрес
            
        Возвращает:
            True если локальный IP, иначе False
        """
        # Частные диапазоны IP
        if ip.startswith('10.'):
            return True
        if ip.startswith('172.') and 16 <= int(ip.split('.')[1]) <= 31:
            return True
        if ip.startswith('192.168.'):
            return True
        if ip.startswith('127.'):  # Loopback
            return True
        
        return False
    
    def get_node_summary(self, ip: str) -> Optional[Dict]:
        """
        Получение комплексной сводки об узле
        
        Аргументы:
            ip: IP адрес
            
        Возвращает:
            Сводка об узле с сервисами и соединениями
        """
        node = self.get_node_by_ip(ip)
        if not node:
            return None
        
        # Получение сервисов для этого узла
        services = self.db.get_services_by_node(node['id'])
        
        summary = {
            'node': node,
            'services': services,
            'service_count': len(services),
            'is_local': self.is_local_ip(ip)
        }
        
        return summary