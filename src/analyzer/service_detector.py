"""
Детектор сервисов для идентификации сетевых служб
Сопоставляет порты с сервисами с использованием базы данных IANA и паттернов трафика
"""

import logging
from typing import Dict, Optional, Set
from collections import defaultdict


class ServiceDetector:
    """Обнаруживает сетевые сервисы на основе номеров портов и паттернов трафика"""
    
    # Распространённое сопоставление портов и сервисов (известные порты IANA)
    WELL_KNOWN_PORTS = {
        # Веб-сервисы
        80: 'HTTP',
        443: 'HTTPS',
        8080: 'HTTP-Proxy',
        8443: 'HTTPS-Alt',
        
        # Электронная почта
        25: 'SMTP',
        110: 'POP3',
        143: 'IMAP',
        465: 'SMTPS',
        587: 'SMTP-Submission',
        993: 'IMAPS',
        995: 'POP3S',
        
        # Передача файлов
        20: 'FTP-Data',
        21: 'FTP',
        22: 'SSH/SFTP',
        69: 'TFTP',
        115: 'SFTP',
        
        # Удалённый доступ
        23: 'Telnet',
        3389: 'RDP',
        5900: 'VNC',
        5901: 'VNC-1',
        
        # Базы данных
        1433: 'MSSQL',
        1521: 'Oracle',
        3306: 'MySQL',
        5432: 'PostgreSQL',
        6379: 'Redis',
        27017: 'MongoDB',
        
        # Сетевые сервисы
        53: 'DNS',
        67: 'DHCP-Server',
        68: 'DHCP-Client',
        123: 'NTP',
        161: 'SNMP',
        162: 'SNMP-Trap',
        389: 'LDAP',
        636: 'LDAPS',
        
        # Обмен сообщениями
        5222: 'XMPP',
        5269: 'XMPP-Server',
        6667: 'IRC',
        
        # Медиа
        554: 'RTSP',
        1935: 'RTMP',
        
        # Службы Windows
        135: 'MS-RPC',
        137: 'NetBIOS-NS',
        138: 'NetBIOS-DGM',
        139: 'NetBIOS-SSN',
        445: 'SMB/CIFS',
        
        # Другие распространённые сервисы
        514: 'Syslog',
        515: 'LPD',
        631: 'IPP',
        9200: 'Elasticsearch',
        9300: 'Elasticsearch-Transport',
        
        # Разработка
        3000: 'Node.js-Dev',
        4200: 'Angular-Dev',
        5000: 'Flask-Dev',
        8000: 'Django-Dev',
        8888: 'Jupyter',
    }
    
    def __init__(self, database, min_packets: int = 3):
        """
        Инициализация детектора сервисов
        
        Аргументы:
            database: Экземпляр InventoryDatabase
            min_packets: Минимальное количество пакетов для учёта сервиса как активного
        """
        self.db = database
        self.min_packets = min_packets
        self.logger = logging.getLogger(__name__)
        
        # Кэш для отслеживания активности сервисов
        # Структура: {(ip, port, protocol): packet_count}
        self.service_cache = defaultdict(int)
        
        # Множество обнаруженных сервисов
        self.detected_services: Set[tuple] = set()
        
        # Статистика
        self.new_services_detected = 0
        self.packets_analyzed = 0
    
    def analyze_packet(self, packet_info: Dict, node_id: int = None) -> Optional[Dict]:
        """
        Анализ пакета для обнаружения сервисов
        
        Аргументы:
            packet_info: Обработанная информация о пакете
            node_id: ID узла (опционально)
            
        Возвращает:
            Информация о сервисе при обнаружении
        """
        self.packets_analyzed += 1
        
        # Извлечение релевантной информации
        src_ip = packet_info.get('src_ip')
        dst_ip = packet_info.get('dst_ip')
        src_port = packet_info.get('src_port')
        dst_port = packet_info.get('dst_port')
        transport = packet_info.get('transport')
        
        if not all([src_ip, dst_ip, transport]):
            return None
        
        detected_service = None
        
        # Проверка порта назначения (серверная сторона)
        if dst_port and self._is_service_port(dst_port):
            service_key = (dst_ip, dst_port, transport)
            self.service_cache[service_key] += 1
            
            # Обнаружение сервиса при достижении порога
            if self.service_cache[service_key] >= self.min_packets:
                detected_service = self._detect_service(dst_ip, dst_port, transport, node_id)
        
        # Проверка исходного порта (для ответов от серверов)
        if src_port and self._is_service_port(src_port):
            service_key = (src_ip, src_port, transport)
            self.service_cache[service_key] += 1
            
            # Обнаружение сервиса при достижении порога
            if self.service_cache[service_key] >= self.min_packets:
                detected_service = self._detect_service(src_ip, src_port, transport, node_id)
        
        return detected_service
    
    def _is_service_port(self, port: int) -> bool:
        """
        Проверка, является ли порт вероятным сервисным портом
        
        Аргументы:
            port: Номер порта
            
        Возвращает:
            True если вероятно сервисный порт
        """
        # Известные порты (0-1023)
        if port <= 1023:
            return True
        
        # Зарегистрированные порты, которые мы отслеживаем
        if port in self.WELL_KNOWN_PORTS:
            return True
        
        # Распространённые высокие порты для сервисов
        common_high_ports = [3000, 3306, 5000, 5432, 6379, 8000, 8080, 8443, 8888, 9200, 27017]
        if port in common_high_ports:
            return True
        
        return False
    
    def _detect_service(self, ip: str, port: int, protocol: str, node_id: int = None) -> Optional[Dict]:
        """
        Обнаружение и запись сервиса
        
        Аргументы:
            ip: IP адрес
            port: Номер порта
            protocol: Протокол (TCP/UDP)
            node_id: ID узла (опционально)
            
        Возвращает:
            Словарь с информацией о сервисе
        """
        service_key = (ip, port, protocol)
        
        # Проверка, уже ли обнаружен
        if service_key in self.detected_services:
            return None
        
        # Получение имени сервиса
        service_name = self.get_service_name(port, protocol)
        
        # Получение или создание узла
        if not node_id:
            node = self.db.get_node_by_ip(ip)
            if node:
                node_id = node['id']
            else:
                node_id = self.db.add_or_update_node(ip=ip)
        
        if node_id <= 0:
            return None
        
        # Добавление сервиса в базу данных
        service_id = self.db.add_or_update_service(
            node_id=node_id,
            port=port,
            protocol=protocol,
            service_name=service_name
        )
        
        if service_id > 0:
            self.detected_services.add(service_key)
            self.new_services_detected += 1
            self.logger.info(f"Сервис обнаружен: {ip}:{port}/{protocol} - {service_name}")
            
            return {
                'ip': ip,
                'port': port,
                'protocol': protocol,
                'service_name': service_name,
                'node_id': node_id,
                'service_id': service_id
            }
        
        return None
    
    def get_service_name(self, port: int, protocol: str = None) -> str:
        """
        Получение имени сервиса для порта
        
        Аргументы:
            port: Номер порта
            protocol: Протокол (опционально)
            
        Возвращает:
            Имя сервиса
        """
        service_name = self.WELL_KNOWN_PORTS.get(port)
        
        if service_name:
            return service_name
        
        # Категоризация по диапазону портов
        if port < 1024:
            return f"Системный-Сервис-{port}"
        elif port < 49152:
            return f"Зарегистрированный-Сервис-{port}"
        else:
            return f"Динамический-Порт-{port}"
    
    def get_services_by_ip(self, ip: str) -> list:
        """
        Получение всех сервисов для IP адреса
        
        Аргументы:
            ip: IP адрес
            
        Возвращает:
            Список словарей сервисов
        """
        node = self.db.get_node_by_ip(ip)
        if not node:
            return []
        
        return self.db.get_services_by_node(node['id'])
    
    def is_common_service(self, port: int) -> bool:
        """
        Проверка, является ли порт распространённым сервисом
        
        Аргументы:
            port: Номер порта
            
        Возвращает:
            True если распространённый сервис
        """
        return port in self.WELL_KNOWN_PORTS
    
    def get_service_category(self, port: int) -> str:
        """
        Получение категории сервиса
        
        Аргументы:
            port: Номер порта
            
        Возвращает:
            Категория сервиса
        """
        service_name = self.WELL_KNOWN_PORTS.get(port, '')
        
        # Веб-сервисы
        if any(x in service_name.upper() for x in ['HTTP', 'WEB']):
            return 'Веб'
        
        # Электронная почта
        if any(x in service_name.upper() for x in ['SMTP', 'POP', 'IMAP', 'MAIL']):
            return 'Почта'
        
        # Базы данных
        if any(x in service_name.upper() for x in ['SQL', 'REDIS', 'MONGO', 'ORACLE']):
            return 'База данных'
        
        # Передача файлов
        if any(x in service_name.upper() for x in ['FTP', 'SFTP', 'TFTP']):
            return 'Передача файлов'
        
        # Удалённый доступ
        if any(x in service_name.upper() for x in ['SSH', 'RDP', 'VNC', 'TELNET']):
            return 'Удалённый доступ'
        
        # Сеть
        if any(x in service_name.upper() for x in ['DNS', 'DHCP', 'SNMP', 'NTP']):
            return 'Сеть'
        
        return 'Другое'
    
    def get_statistics(self) -> Dict:
        """
        Получение статистики детектора
        
        Возвращает:
            Словарь со статистикой
        """
        return {
            'packets_analyzed': self.packets_analyzed,
            'new_services_detected': self.new_services_detected,
            'total_detected_services': len(self.detected_services),
            'services_in_cache': len(self.service_cache)
        }
    
    def get_service_summary(self) -> Dict:
        """
        Получение сводки обнаруженных сервисов по категориям
        
        Возвращает:
            Словарь с количеством сервисов по категориям
        """
        summary = defaultdict(int)
        
        for (ip, port, protocol) in self.detected_services:
            category = self.get_service_category(port)
            summary[category] += 1
        
        return dict(summary)