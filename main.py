#!/usr/bin/env python3
"""
InventNetwork - Основной файл запуска
Система обнаружения сетевых ресурсов для пассивного анализа трафика
"""

import os
import sys
import logging
import signal
import yaml
import threading
import time
from pathlib import Path

# Добавляем src в путь
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from src.storage.database import InventoryDatabase
from src.sniffer.capture_engine import CaptureEngine
from src.processor.packet_processor import PacketProcessor
from src.analyzer.node_detector import NodeDetector
from src.analyzer.os_profiler import OSProfiler
from src.analyzer.service_detector import ServiceDetector
from src.api.web_interface import WebInterface


class InventNetwork:
    """Основной класс приложения"""
    
    def __init__(self, config_path='config/config.yaml'):
        """
        Инициализация приложения InventNetwork
        
        Аргументы:
            config_path: Путь к файлу конфигурации
        """
        self.config = self._load_config(config_path)
        self.running = False
        
        # Настройка логирования
        self._setup_logging()
        self.logger = logging.getLogger(__name__)
        
        # Инициализация компонентов
        self.logger.info("Инициализация компонентов InventNetwork...")
        
        # Создание каталогов данных, если они не существуют
        os.makedirs('data', exist_ok=True)
        os.makedirs('logs', exist_ok=True)
        
        # Инициализация базы данных
        db_path = self.config['database']['path']
        self.db = InventoryDatabase(db_path)
        
        # Инициализация анализаторов
        self.node_detector = NodeDetector(self.db)
        self.os_profiler = OSProfiler(self.db)
        self.service_detector = ServiceDetector(
            self.db,
            min_packets=self.config['analysis']['min_packets_for_service']
        )
        
        # Инициализация процессора пакетов
        self.packet_processor = PacketProcessor()
        
        # Инициализация механизма захвата
        self.capture_engine = CaptureEngine(
            interface=self.config['network']['interface'],
            bpf_filter=self.config['network']['bpf_filter'],
            promisc=self.config['network']['promiscuous'],
            exclude_ipv6=self.config['network'].get('exclude_ipv6', False),
            packet_callback=self._process_packet
        )
        
        # Инициализация веб-интерфейса
        self.web_interface = WebInterface(
            database=self.db,
            node_detector=self.node_detector,
            os_profiler=self.os_profiler,
            service_detector=self.service_detector,
            host=self.config['web']['host'],
            port=self.config['web']['port'],
            debug=self.config['web']['debug']
        )
        
        # Настройка обработчиков сигналов
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
        
        self.logger.info("InventNetwork успешно инициализирован")
    
    def _load_config(self, config_path):
        """Загрузка конфигурации из YAML файла"""
        try:
            with open(config_path, 'r') as f:
                return yaml.safe_load(f)
        except Exception as e:
            print(f"Ошибка загрузки конфигурации: {e}")
            print("Используется конфигурация по умолчанию")
            return self._get_default_config()
    
    def _get_default_config(self):
        """Получение конфигурации по умолчанию"""
        return {
            'network': {
                'interface': 'eth0',
                'promiscuous': True,
                'bpf_filter': '',
                'timeout': 1
            },
            'analysis': {
                'node_timeout': 300,
                'min_packets_for_service': 3,
                'os_detection': True,
                'service_detection': True
            },
            'database': {
                'path': 'data/inventory.db',
                'commit_interval': 10
            },
            'web': {
                'host': '127.0.0.1',
                'port': 5000,
                'debug': True
            },
            'logging': {
                'level': 'INFO',
                'file': 'logs/inventnetwork.log',
                'console': True
            }
        }
    
    def _setup_logging(self):
        """Настройка конфигурации логирования"""
        log_level = getattr(logging, self.config['logging']['level'])
        log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        
        # Создание форматтеров и обработчиков
        formatter = logging.Formatter(log_format)
        
        # Файловый обработчик
        log_file = self.config['logging']['file']
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        file_handler = logging.FileHandler(log_file)
        file_handler.setFormatter(formatter)
        
        # Консольный обработчик
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        
        # Конфигурация корневого логгера
        root_logger = logging.getLogger()
        root_logger.setLevel(log_level)
        root_logger.addHandler(file_handler)
        
        if self.config['logging']['console']:
            root_logger.addHandler(console_handler)
    
    def _process_packet(self, packet):
        """
        Обработка захваченного пакета
        
        Аргументы:
            packet: Объект пакета Scapy
        """
        try:
            # Обработка пакета для извлечения информации
            packet_info = self.packet_processor.process_packet(packet)
            
            if not packet_info:
                return
            
            # Обнаружение узлов
            node_id = self.node_detector.process_packet(packet_info)
            
            # Анализ для определения ОС
            if self.config['analysis']['os_detection'] and node_id:
                self.os_profiler.analyze_packet(packet_info, node_id)
            
            # Обнаружение служб
            if self.config['analysis']['service_detection']:
                self.service_detector.analyze_packet(packet_info, node_id)
            
            # Запись соединений
            if packet_info.get('src_ip') and packet_info.get('dst_ip'):
                self.db.add_or_update_connection(
                    source_ip=packet_info['src_ip'],
                    dest_ip=packet_info['dst_ip'],
                    source_port=packet_info.get('src_port', 0),
                    dest_port=packet_info.get('dst_port', 0),
                    protocol=packet_info.get('transport', 'Неизвестно'),
                    packet_size=packet_info.get('size', 0)
                )
        
        except Exception as e:
            self.logger.error(f"Ошибка обработки пакета: {e}")
    
    def _signal_handler(self, signum, frame):
        """Обработка сигналов завершения работы"""
        self.logger.info(f"Получен сигнал {signum}, завершение работы...")
        self.stop()
    
    def _print_banner(self):
        """Вывод баннера приложения"""
        banner = """
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   ██╗███╗   ██╗██╗   ██╗███████╗███╗   ██╗████████╗     ║
║   ██║████╗  ██║██║   ██║██╔════╝████╗  ██║╚══██╔══╝     ║
║   ██║██╔██╗ ██║██║   ██║█████╗  ██╔██╗ ██║   ██║        ║
║   ██║██║╚██╗██║╚██╗ ██╔╝██╔══╝  ██║╚██╗██║   ██║        ║
║   ██║██║ ╚████║ ╚████╔╝ ███████╗██║ ╚████║   ██║        ║
║   ╚═╝╚═╝  ╚═══╝  ╚═══╝  ╚══════╝╚═╝  ╚═══╝   ╚═╝        ║
║                                                           ║
║        Система обнаружения сетевых ресурсов v1.0         ║
║        Пассивный анализ трафика для Kali Linux           ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
        """
        print(banner)
    
    def _print_status(self):
        """Вывод текущего статуса"""
        print("\n" + "="*60)
        print("СТАТУС INVENTNETWORK")
        print("="*60)
        
        # Статистика механизма захвата
        capture_stats = self.capture_engine.get_statistics()
        print(f"\nМеханизм захвата:")
        print(f"   Интерфейс: {capture_stats['interface']}")
        print(f"   Статус: {'Запущен' if capture_stats['is_running'] else 'Остановлен'}")
        print(f"   Пакетов: {capture_stats['packet_count']}")
        print(f"   Скорость: {capture_stats['packets_per_second']:.2f} пак/сек")
        
        # Статистика процессора
        proc_stats = self.packet_processor.get_statistics()
        print(f"\nПроцессор пакетов:")
        print(f"   Обработано: {proc_stats['processed_count']}")
        print(f"   Отфильтровано: {proc_stats['filtered_count']}")
        print(f"   Принято: {proc_stats['passed_count']}")
        
        # Статистика детектора узлов
        node_stats = self.node_detector.get_statistics()
        print(f"\nДетектор узлов:")
        print(f"   Новых узлов: {node_stats['new_nodes_detected']}")
        print(f"   Всего известно: {node_stats['total_known_nodes']}")
        print(f"   Активных IP: {node_stats['active_ips_current_session']}")
        
        # Статистика профилировщика ОС
        os_stats = self.os_profiler.get_statistics()
        print(f"\nПрофилировщик ОС:")
        print(f"   ОС обнаружено: {os_stats['os_detected_count']}")
        print(f"   Пакетов проанализировано: {os_stats['packets_analyzed']}")
        
        # Статистика детектора служб
        service_stats = self.service_detector.get_statistics()
        print(f"\nДетектор служб:")
        print(f"   Служб обнаружено: {service_stats['new_services_detected']}")
        print(f"   Всего служб: {service_stats['total_detected_services']}")
        
        # Статистика базы данных
        db_stats = self.db.get_statistics()
        print(f"\nБаза данных:")
        print(f"   Активных узлов: {db_stats['active_nodes']}")
        print(f"   Всего служб: {db_stats['total_services']}")
        print(f"   Соединений: {db_stats['total_connections']}")
        
        print(f"\nВеб-интерфейс: http://{self.config['web']['host']}:{self.config['web']['port']}")
        print("="*60 + "\n")
    
    def start(self):
        """Запуск приложения"""
        self._print_banner()
        
        # Проверка прав
        if not CaptureEngine.check_permissions():
            self.logger.error("Недостаточно прав. Запустите с правами sudo/root.")
            print("\nОШИБКА: Для захвата пакетов требуются права root.")
            print("   Пожалуйста, запустите с: sudo python3 main.py\n")
            return
        
        self.logger.info("Запуск InventNetwork...")
        self.running = True
        
        # Запуск захвата пакетов
        self.logger.info("Запуск захвата пакетов...")
        self.capture_engine.start()
        
        # Запуск веб-интерфейса в отдельном потоке
        self.logger.info("Запуск веб-интерфейса...")
        web_thread = threading.Thread(target=self.web_interface.run, daemon=True)
        web_thread.start()
        
        # Ожидание запуска компонентов
        time.sleep(2)
        
        # Вывод начального статуса
        self._print_status()
        
        # Цикл обновления статуса
        try:
            while self.running:
                time.sleep(30)  # Обновление каждые 30 секунд
                if self.running:
                    self._print_status()
                    
                    # Пометить неактивные узлы
                    self.node_detector.mark_inactive_nodes(
                        self.config['analysis']['node_timeout']
                    )
        
        except KeyboardInterrupt:
            self.logger.info("Получено прерывание с клавиатуры")
        
        finally:
            self.stop()
    
    def stop(self):
        """Остановка приложения"""
        if not self.running:
            return
        
        self.logger.info("Остановка InventNetwork...")
        self.running = False
        
        # Остановка механизма захвата
        self.capture_engine.stop()
        
        # Вывод финальной статистики
        print("\n" + "="*60)
        print("ФИНАЛЬНАЯ СТАТИСТИКА")
        print("="*60)
        self._print_status()
        
        # Закрытие базы данных
        self.db.close()
        
        self.logger.info("InventNetwork остановлен")
        print("\nInventNetwork успешно остановлен\n")


def main():
    """Основная точка входа"""
    # Проверка операционной системы
    if sys.platform != 'linux':
        print("Предупреждение: Это приложение оптимизировано для Linux систем.")
        print("   Некоторые функции могут работать некорректно на других платформах.\n")
    
    # Создание и запуск приложения
    app = InventNetwork()
    app.start()


if __name__ == '__main__':
    main()