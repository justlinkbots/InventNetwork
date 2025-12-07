"""
Механизм захвата сетевого трафика
Использует Scapy для захвата пакетов в Linux системах
"""

import logging
import threading
from typing import Callable, Optional
from scapy.all import sniff, conf, get_if_list
from scapy.packet import Packet
import time


class CaptureEngine:
    """Механизм захвата сетевых пакетов, оптимизированный для Linux"""
    
    def __init__(self, interface: str = None, bpf_filter: str = "",
                 promisc: bool = True, packet_callback: Callable = None,
                 exclude_ipv6: bool = False):
        """
        Инициализация механизма захвата
        
        Аргументы:
            interface: Сетевой интерфейс для захвата (например, 'eth0', 'wlan0')
            bpf_filter: Строка фильтра BPF для фильтрации пакетов
            promisc: Включить режим прослушивания всего трафика
            packet_callback: Функция обратного вызова для обработки захваченных пакетов
            exclude_ipv6: Исключить IPv6 трафик из захвата
        """
        self.interface = interface or self._get_default_interface()
        self.exclude_ipv6 = exclude_ipv6
        
        # Построение итогового фильтра BPF
        self.bpf_filter = self._build_bpf_filter(bpf_filter, exclude_ipv6)
        
        self.promisc = promisc
        self.packet_callback = packet_callback
        
        self.is_running = False
        self.capture_thread = None
        self.packet_count = 0
        self.start_time = None
        
        self.logger = logging.getLogger(__name__)
        
        # Проверка существования интерфейса
        if self.interface not in get_if_list():
            self.logger.warning(f"Интерфейс {self.interface} не найден. Доступные: {get_if_list()}")
            self.interface = self._get_default_interface()
            self.logger.info(f"Используется интерфейс по умолчанию: {self.interface}")
    
    def _build_bpf_filter(self, base_filter: str, exclude_ipv6: bool) -> str:
        """
        Построение итогового фильтра BPF с исключением IPv6 при необходимости
        
        Аргументы:
            base_filter: Базовая строка фильтра BPF
            exclude_ipv6: Исключать ли IPv6 трафик
            
        Возвращает:
            Итоговая строка фильтра BPF
        """
        filters = []
        
        # Добавление исключения IPv6, если запрошено
        if exclude_ipv6:
            filters.append("not ip6")
        
        # Добавление базового фильтра, если предоставлен
        if base_filter and base_filter.strip():
            filters.append(f"({base_filter})")
        
        # Объединение фильтров с AND
        return " and ".join(filters) if filters else ""
    
    def _get_default_interface(self) -> str:
        """Получение сетевого интерфейса по умолчанию для Linux"""
        try:
            # Попытка получения интерфейса по умолчанию из Scapy
            default_iface = conf.iface
            if default_iface and default_iface in get_if_list():
                return default_iface
            
            # Резервный вариант: первый не loopback интерфейс
            interfaces = get_if_list()
            for iface in interfaces:
                if iface != 'lo' and not iface.startswith('docker'):
                    return iface
            
            # Последний вариант: возврат первого интерфейса
            return interfaces[0] if interfaces else 'eth0'
            
        except Exception as e:
            self.logger.error(f"Ошибка получения интерфейса по умолчанию: {e}")
            return 'eth0'
    
    def _packet_handler(self, packet: Packet):
        """
        Внутренний обработчик пакетов
        
        Аргументы:
            packet: Захваченный пакет
        """
        try:
            self.packet_count += 1
            
            # Вызов пользовательской функции обратного вызова, если предоставлена
            if self.packet_callback:
                self.packet_callback(packet)
                
        except Exception as e:
            self.logger.error(f"Ошибка обработки пакета: {e}")
    
    def start(self):
        """Запуск захвата пакетов в отдельном потоке"""
        if self.is_running:
            self.logger.warning("Механизм захвата уже запущен")
            return
        
        self.is_running = True
        self.start_time = time.time()
        self.packet_count = 0
        
        # Запуск захвата в отдельном потоке
        self.capture_thread = threading.Thread(target=self._capture_loop, daemon=True)
        self.capture_thread.start()
        
        self.logger.info(f"Запущен захват пакетов на интерфейсе: {self.interface}")
        if self.bpf_filter:
            self.logger.info(f"Используется фильтр BPF: {self.bpf_filter}")
    
    def _capture_loop(self):
        """Основной цикл захвата, выполняющийся в отдельном потоке"""
        try:
            # Начало захвата
            # store=0 означает не хранить пакеты в памяти (лучше для длительного захвата)
            sniff(
                iface=self.interface,
                prn=self._packet_handler,
                filter=self.bpf_filter if self.bpf_filter else None,
                promisc=self.promisc,
                store=0,
                stop_filter=lambda x: not self.is_running
            )
            
        except PermissionError:
            self.logger.error("Доступ запрещён. Запустите с правами sudo/root для захвата пакетов.")
            self.is_running = False
            
        except Exception as e:
            self.logger.error(f"Ошибка захвата: {e}")
            self.is_running = False
    
    def stop(self):
        """Остановка захвата пакетов"""
        if not self.is_running:
            self.logger.warning("Механизм захвата не запущен")
            return
        
        self.is_running = False
        
        # Ожидание завершения потока захвата
        if self.capture_thread and self.capture_thread.is_alive():
            self.capture_thread.join(timeout=5)
        
        elapsed_time = time.time() - self.start_time if self.start_time else 0
        
        self.logger.info(f"Захват пакетов остановлен. Захвачено {self.packet_count} пакетов за {elapsed_time:.2f} секунд")
    
    def get_statistics(self) -> dict:
        """
        Получение статистики захвата
        
        Возвращает:
            Словарь со статистикой захвата
        """
        elapsed_time = time.time() - self.start_time if self.start_time else 0
        packets_per_second = self.packet_count / elapsed_time if elapsed_time > 0 else 0
        
        return {
            'interface': self.interface,
            'is_running': self.is_running,
            'packet_count': self.packet_count,
            'elapsed_time': elapsed_time,
            'packets_per_second': packets_per_second,
            'bpf_filter': self.bpf_filter
        }
    
    def set_callback(self, callback: Callable):
        """
        Установка или обновление функции обратного вызова для пакетов
        
        Аргументы:
            callback: Функция для вызова для каждого захваченного пакета
        """
        self.packet_callback = callback
        self.logger.info("Функция обратного вызова для пакетов обновлена")
    
    @staticmethod
    def list_interfaces() -> list:
        """
        Список всех доступных сетевых интерфейсов
        
        Возвращает:
            Список имён интерфейсов
        """
        return get_if_list()
    
    @staticmethod
    def check_permissions() -> bool:
        """
        Проверка наличия необходимых прав для захвата пакетов
        
        Возвращает:
            True если есть права, иначе False
        """
        import os
        return os.geteuid() == 0  # Проверка запуска от root в Linux