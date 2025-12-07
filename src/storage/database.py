"""
Модуль базы данных для хранения данных сетевой инвентаризации
Использует SQLite для простоты и портативности
"""

import sqlite3
import logging
from datetime import datetime
from typing import List, Dict, Optional, Tuple
import json


class InventoryDatabase:
    """Управляет SQLite базой данных для сетевой инвентаризации"""
    
    def __init__(self, db_path: str = "data/inventory.db"):
        """
        Инициализация подключения к базе данных
        
        Args:
            db_path: Путь к файлу базы данных SQLite
        """
        self.db_path = db_path
        self.conn = None
        self.logger = logging.getLogger(__name__)
        self._connect()
        self._create_tables()
    
    def _connect(self):
        """Установить подключение к базе данных"""
        try:
            self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            self.logger.info(f"Connected to database: {self.db_path}")
        except sqlite3.Error as e:
            self.logger.error(f"Database connection error: {e}")
            raise
    
    def _create_tables(self):
        """Создать схему базы данных"""
        cursor = self.conn.cursor()
        
        # Таблица узлов - обнаруженные сетевые устройства
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL UNIQUE,
                mac_address TEXT,
                hostname TEXT,
                os_type TEXT,
                os_confidence INTEGER DEFAULT 0,
                device_type TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                packet_count INTEGER DEFAULT 0,
                is_active BOOLEAN DEFAULT 1
            )
        """)
        
        # Таблица сервисов - обнаруженные сервисы на узлах
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS services (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id INTEGER NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                service_name TEXT,
                banner TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                packet_count INTEGER DEFAULT 0,
                FOREIGN KEY (node_id) REFERENCES nodes(id),
                UNIQUE(node_id, port, protocol)
            )
        """)
        
        # Таблица соединений - паттерны коммуникации
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT NOT NULL,
                dest_ip TEXT NOT NULL,
                source_port INTEGER,
                dest_port INTEGER,
                protocol TEXT NOT NULL,
                packet_count INTEGER DEFAULT 0,
                byte_count INTEGER DEFAULT 0,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(source_ip, dest_ip, source_port, dest_port, protocol)
            )
        """)
        
        # Таблица статистики трафика
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS traffic_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                total_packets INTEGER DEFAULT 0,
                total_bytes INTEGER DEFAULT 0,
                active_nodes INTEGER DEFAULT 0,
                active_services INTEGER DEFAULT 0
            )
        """)
        
        self.conn.commit()
        self.logger.info("Database tables created/verified")
    
    def add_or_update_node(self, ip: str, mac: str = None, hostname: str = None,
                          os_type: str = None, os_confidence: int = 0,
                          device_type: str = None) -> int:
        """
        Добавить новый узел или обновить существующий
        
        Args:
            ip: IP адрес
            mac: MAC адрес
            hostname: Имя хоста
            os_type: Тип операционной системы
            os_confidence: Уверенность определения ОС (0-100)
            device_type: Тип устройства (роутер, сервер, рабочая станция и т.д.)
            
        Returns:
            ID узла
        """
        cursor = self.conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO nodes (ip_address, mac_address, hostname, os_type, 
                                 os_confidence, device_type, last_seen, packet_count)
                VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, 1)
                ON CONFLICT(ip_address) DO UPDATE SET
                    mac_address = COALESCE(?, mac_address),
                    hostname = COALESCE(?, hostname),
                    os_type = COALESCE(?, os_type),
                    os_confidence = CASE WHEN ? > os_confidence THEN ? ELSE os_confidence END,
                    device_type = COALESCE(?, device_type),
                    last_seen = CURRENT_TIMESTAMP,
                    packet_count = packet_count + 1,
                    is_active = 1
            """, (ip, mac, hostname, os_type, os_confidence, device_type,
                  mac, hostname, os_type, os_confidence, os_confidence, device_type))
            
            self.conn.commit()
            
            # Получить ID узла
            cursor.execute("SELECT id FROM nodes WHERE ip_address = ?", (ip,))
            node_id = cursor.fetchone()[0]
            
            return node_id
            
        except sqlite3.Error as e:
            self.logger.error(f"Error adding/updating node {ip}: {e}")
            self.conn.rollback()
            return -1
    
    def add_or_update_service(self, node_id: int, port: int, protocol: str,
                             service_name: str = None, banner: str = None) -> int:
        """
        Добавить новый сервис или обновить существующий
        
        Args:
            node_id: ID узла
            port: Номер порта
            protocol: Протокол (TCP/UDP)
            service_name: Название сервиса
            banner: Баннер сервиса
            
        Returns:
            ID сервиса
        """
        cursor = self.conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO services (node_id, port, protocol, service_name, banner, 
                                    last_seen, packet_count)
                VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, 1)
                ON CONFLICT(node_id, port, protocol) DO UPDATE SET
                    service_name = COALESCE(?, service_name),
                    banner = COALESCE(?, banner),
                    last_seen = CURRENT_TIMESTAMP,
                    packet_count = packet_count + 1
            """, (node_id, port, protocol, service_name, banner,
                  service_name, banner))
            
            self.conn.commit()
            return cursor.lastrowid
            
        except sqlite3.Error as e:
            self.logger.error(f"Error adding/updating service: {e}")
            self.conn.rollback()
            return -1
    
    def add_or_update_connection(self, source_ip: str, dest_ip: str,
                                source_port: int, dest_port: int,
                                protocol: str, packet_size: int = 0):
        """
        Записать или обновить соединение между узлами
        
        Args:
            source_ip: IP адрес источника
            dest_ip: IP адрес назначения
            source_port: Порт источника
            dest_port: Порт назначения
            protocol: Протокол
            packet_size: Размер пакета в байтах
        """
        cursor = self.conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO connections (source_ip, dest_ip, source_port, dest_port,
                                       protocol, packet_count, byte_count, last_seen)
                VALUES (?, ?, ?, ?, ?, 1, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(source_ip, dest_ip, source_port, dest_port, protocol) 
                DO UPDATE SET
                    packet_count = packet_count + 1,
                    byte_count = byte_count + ?,
                    last_seen = CURRENT_TIMESTAMP
            """, (source_ip, dest_ip, source_port, dest_port, protocol,
                  packet_size, packet_size))
            
            self.conn.commit()
            
        except sqlite3.Error as e:
            self.logger.error(f"Error adding/updating connection: {e}")
            self.conn.rollback()
    
    def get_all_nodes(self, active_only: bool = True) -> List[Dict]:
        """
        Получить все узлы из базы данных
        
        Args:
            active_only: Вернуть только активные узлы
            
        Returns:
            Список словарей узлов
        """
        cursor = self.conn.cursor()
        
        query = "SELECT * FROM nodes"
        if active_only:
            query += " WHERE is_active = 1"
        query += " ORDER BY last_seen DESC"
        
        try:
            cursor.execute(query)
            rows = cursor.fetchall()
            
            # Безопасно преобразовать строки в словари
            result = []
            for row in rows:
                try:
                    result.append(dict(row))
                except (IndexError, TypeError) as e:
                    self.logger.warning(f"Error converting row to dict: {e}")
                    continue
            
            return result
        except sqlite3.Error as e:
            self.logger.error(f"Error fetching nodes: {e}")
            return []
    
    def get_node_by_ip(self, ip: str) -> Optional[Dict]:
        """Получить узел по IP адресу"""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM nodes WHERE ip_address = ?", (ip,))
        row = cursor.fetchone()
        return dict(row) if row else None
    
    def get_services_by_node(self, node_id: int) -> List[Dict]:
        """Получить все сервисы для конкретного узла"""
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT * FROM services 
            WHERE node_id = ? 
            ORDER BY port
        """, (node_id,))
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    
    def get_all_connections(self, limit: int = 100) -> List[Dict]:
        """Получить последние соединения"""
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT * FROM connections 
            ORDER BY last_seen DESC 
            LIMIT ?
        """, (limit,))
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    
    def get_statistics(self) -> Dict:
        """Получить общую статистику"""
        cursor = self.conn.cursor()
        
        stats = {}
        
        # Всего узлов
        cursor.execute("SELECT COUNT(*) as count FROM nodes WHERE is_active = 1")
        stats['active_nodes'] = cursor.fetchone()[0]
        
        # Всего сервисов
        cursor.execute("SELECT COUNT(*) as count FROM services")
        stats['total_services'] = cursor.fetchone()[0]
        
        # Всего соединений
        cursor.execute("SELECT COUNT(*) as count FROM connections")
        stats['total_connections'] = cursor.fetchone()[0]
        
        # Всего пакетов
        cursor.execute("SELECT SUM(packet_count) as total FROM nodes")
        result = cursor.fetchone()[0]
        stats['total_packets'] = result if result else 0
        
        return stats
    
    def mark_inactive_nodes(self, timeout_seconds: int = 300):
        """Пометить узлы как неактивные, если не видны недавно"""
        cursor = self.conn.cursor()
        cursor.execute("""
            UPDATE nodes 
            SET is_active = 0 
            WHERE (julianday('now') - julianday(last_seen)) * 86400 > ?
        """, (timeout_seconds,))
        self.conn.commit()
        
        affected = cursor.rowcount
        if affected > 0:
            self.logger.info(f"Marked {affected} nodes as inactive")
    
    def close(self):
        """Закрыть подключение к базе данных"""
        if self.conn:
            self.conn.close()
            self.logger.info("Database connection closed")
