"""
Профилировщик ОС для пассивного определения операционной системы
Использует TTL, размер TCP окна и другие характеристики пакетов
"""

import logging
from typing import Dict, Optional, Tuple
from collections import defaultdict


class OSProfiler:
    """Пассивное определение ОС на основе анализа пакетов"""
    
    # База данных отпечатков ОС на основе значений TTL
    TTL_SIGNATURES = {
        64: ['Linux', 'Unix', 'MacOS', 'iOS', 'Android'],
        128: ['Windows'],
        255: ['Cisco IOS', 'Сетевое устройство'],
        32: ['Windows 95/98'],
        60: ['Старый Linux'],
        254: ['Solaris']
    }
    
    # Отпечатки размеров TCP окна (распространённые значения)
    WINDOW_SIGNATURES = {
        5840: 'Linux 2.4/2.6',
        8192: 'Windows (старые версии)',
        16384: 'Windows (современные)',
        65535: 'Linux/Unix (современные)',
        64240: 'Windows 7/8/10',
        29200: 'Linux (некоторые дистрибутивы)'
    }
    
    def __init__(self, database):
        """
        Инициализация профилировщика ОС
        
        Аргументы:
            database: Экземпляр InventoryDatabase
        """
        self.db = database
        self.logger = logging.getLogger(__name__)
        
        # Кэш данных определения ОС для каждого IP
        # Структура: {ip: {'ttl': [значения], 'window': [значения], 'options': []}}
        self.fingerprint_cache = defaultdict(lambda: {
            'ttl': [],
            'window': [],
            'options': []
        })
        
        # Статистика
        self.os_detected_count = 0
        self.packets_analyzed = 0
    
    def analyze_packet(self, packet_info: Dict, node_id: int = None) -> Optional[Tuple[str, int]]:
        """
        Анализ пакета для определения ОС
        
        Аргументы:
            packet_info: Обработанная информация о пакете
            node_id: ID узла (опционально)
            
        Возвращает:
            Кортеж (тип ОС, уверенность) или None
        """
        self.packets_analyzed += 1
        
        src_ip = packet_info.get('src_ip')
        if not src_ip:
            return None
        
        # Сбор данных для отпечатка
        ttl = packet_info.get('ttl')
        tcp_window = packet_info.get('tcp_window')
        tcp_options = packet_info.get('tcp_options', [])
        
        # Обновление кэша
        if ttl:
            self.fingerprint_cache[src_ip]['ttl'].append(ttl)
        if tcp_window:
            self.fingerprint_cache[src_ip]['window'].append(tcp_window)
        if tcp_options:
            self.fingerprint_cache[src_ip]['options'].extend(tcp_options)
        
        # Попытка определения ОС
        os_type, confidence = self._detect_os(src_ip)
        
        # Обновление базы данных при обнаружении
        if os_type and node_id:
            self._update_node_os(node_id, os_type, confidence)
        
        return (os_type, confidence) if os_type else None
    
    def _detect_os(self, ip: str) -> Tuple[Optional[str], int]:
        """
        Определение ОС на основе собранных отпечатков
        
        Аргументы:
            ip: IP адрес
            
        Возвращает:
            Кортеж (тип ОС, уверенность в процентах)
        """
        cache = self.fingerprint_cache[ip]
        
        # Нужны хотя бы какие-то данные
        if not cache['ttl']:
            return None, 0
        
        # Получение наиболее частого значения TTL
        ttl_values = cache['ttl']
        most_common_ttl = max(set(ttl_values), key=ttl_values.count)
        
        # Нормализация TTL к начальному значению (учёт хопов)
        initial_ttl = self._normalize_ttl(most_common_ttl)
        
        # Получение кандидатов ОС на основе TTL
        os_candidates = self.TTL_SIGNATURES.get(initial_ttl, [])
        
        if not os_candidates:
            return None, 0
        
        # Начальная уверенность
        confidence = 50
        
        # Уточнение определения с помощью размера TCP окна
        if cache['window']:
            most_common_window = max(set(cache['window']), key=cache['window'].count)
            window_os = self.WINDOW_SIGNATURES.get(most_common_window)
            
            if window_os:
                # Проверка совпадения отпечатка окна с кандидатами по TTL
                for candidate in os_candidates:
                    if candidate.lower() in window_os.lower():
                        confidence += 30
                        return candidate, min(confidence, 95)
        
        # Использование TCP опций для дополнительного уточнения
        if cache['options']:
            # Windows обычно использует определённые паттерны опций
            if any('MSS' in str(opt) for opt in cache['options']):
                confidence += 10
            
            # Linux часто использует SACK и временные метки
            if any('SAckOK' in str(opt) for opt in cache['options']):
                if 'Linux' in os_candidates:
                    confidence += 15
        
        # Возврат наилучшего предположения
        if len(os_candidates) == 1:
            confidence += 20
            return os_candidates[0], min(confidence, 90)
        
        # Несколько кандидатов - возврат наиболее вероятного на основе TTL
        if initial_ttl == 64:
            return 'Linux', confidence
        elif initial_ttl == 128:
            return 'Windows', confidence
        
        return os_candidates[0], confidence
    
    def _normalize_ttl(self, ttl: int) -> int:
        """
        Нормализация TTL к начальному значению
        
        Аргументы:
            ttl: Наблюдаемое значение TTL
            
        Возвращает:
            Предполагаемое начальное значение TTL
        """
        # Распространённые начальные значения TTL
        initial_ttls = [32, 60, 64, 128, 255]
        
        # Поиск ближайшего начального TTL, который больше наблюдаемого
        for initial in initial_ttls:
            if ttl <= initial:
                return initial
        
        return 255
    
    def _update_node_os(self, node_id: int, os_type: str, confidence: int):
        """
        Обновление информации об ОС узла в базе данных
        
        Аргументы:
            node_id: ID узла
            os_type: Определённый тип ОС
            confidence: Уверенность определения (0-100)
        """
        try:
            # Получение текущей информации об узле
            nodes = self.db.get_all_nodes(active_only=False)
            node = next((n for n in nodes if n['id'] == node_id), None)
            
            if not node:
                return
            
            # Обновление только если уверенность выше текущей
            current_confidence = node.get('os_confidence', 0)
            if confidence > current_confidence:
                self.db.add_or_update_node(
                    ip=node['ip_address'],
                    mac=node['mac_address'],
                    os_type=os_type,
                    os_confidence=confidence
                )
                
                self.os_detected_count += 1
                self.logger.info(f"ОС определена для {node['ip_address']}: {os_type} (уверенность: {confidence}%)")
        
        except Exception as e:
            self.logger.error(f"Ошибка обновления ОС узла: {e}")
    
    def get_os_info(self, ip: str) -> Optional[Dict]:
        """
        Получение информации об ОС для IP адреса
        
        Аргументы:
            ip: IP адрес
            
        Возвращает:
            Словарь с информацией об ОС
        """
        os_type, confidence = self._detect_os(ip)
        
        if not os_type:
            return None
        
        cache = self.fingerprint_cache[ip]
        
        return {
            'os_type': os_type,
            'confidence': confidence,
            'ttl_samples': len(cache['ttl']),
            'window_samples': len(cache['window']),
            'most_common_ttl': max(set(cache['ttl']), key=cache['ttl'].count) if cache['ttl'] else None,
            'most_common_window': max(set(cache['window']), key=cache['window'].count) if cache['window'] else None
        }
    
    def get_statistics(self) -> Dict:
        """
        Получение статистики профилировщика
        
        Возвращает:
            Словарь со статистикой
        """
        return {
            'packets_analyzed': self.packets_analyzed,
            'os_detected_count': self.os_detected_count,
            'ips_in_cache': len(self.fingerprint_cache)
        }
    
    def clear_cache(self, ip: str = None):
        """
        Очистка кэша отпечатков
        
        Аргументы:
            ip: Конкретный IP для очистки, или None для очистки всех
        """
        if ip:
            if ip in self.fingerprint_cache:
                del self.fingerprint_cache[ip]
        else:
            self.fingerprint_cache.clear()
        
        self.logger.info(f"Кэш отпечатков очищен" + (f" для {ip}" if ip else ""))