# InventNetwork - Документация

## Описание

InventNetwork - система для пассивного анализа сетевого трафика с целью обнаружения и классификации сетевых узлов в реальном времени.
## Возможности

- Захват и анализ сетевого трафика
- Автоматическое обнаружение узлов (IP-MAC пары)
- Определение операционной системы по TTL и TCP характеристикам
- Идентификация сервисов по портам и протоколам
- Веб-интерфейс с фильтрацией и визуализацией
- Интерактивный граф сетевой топологии
- REST API для программного доступа

## Быстрый старт

### Установка

```bash
cd /path/to/InventNetwork
chmod +x setup.sh
sudo ./setup.sh
```

### Настройка

Отредактируйте `config/config.yaml`:

```yaml
network:
  interface: "eth0"        # Ваш сетевой интерфейс
  exclude_ipv6: true       # Исключить IPv6 трафик
  bpf_filter: ""           # Дополнительные BPF фильтры
```

### Запуск

```bash
sudo venv/bin/python main.py
```

Откройте браузер: `http://127.0.0.1:5000`

## Архитектура

### Модули

**Sniffer Engine** (`src/sniffer/`)
- Захват пакетов с использованием Scapy
- Поддержка BPF фильтров
- Исключение IPv6 трафика

**Packet Processor** (`src/processor/`)
- Разбор заголовков Ethernet, IP, TCP/UDP
- Фильтрация широковещательного трафика
- Извлечение ключевых полей

**Analysis Core** (`src/analyzer/`)
- Node Detector: обнаружение уникальных IP-MAC пар
- OS Profiler: определение ОС по TTL и TCP window size
- Service Detector: идентификация сервисов по портам

**Data Storage** (`src/storage/`)
- SQLite база данных
- Таблицы: nodes, services, connections, traffic_stats

**Web Interface** (`src/api/`)
- Flask REST API
- HTML dashboard с фильтрацией
- Интерактивный граф сети

## Конфигурация

### Параметры сети

```yaml
network:
  interface: "eth0"           # Сетевой интерфейс (eth0, wlan0)
  promiscuous: true           # Promiscuous режим
  exclude_ipv6: true          # Исключить IPv6
  bpf_filter: ""              # BPF фильтр
```

### Примеры BPF фильтров

```yaml
# Только TCP трафик
bpf_filter: "tcp"

# HTTP/HTTPS
bpf_filter: "tcp port 80 or tcp port 443"

# Конкретный хост
bpf_filter: "host 192.168.1.1"

# Исключить SSH
bpf_filter: "not tcp port 22"
```

### Параметры анализа

```yaml
analysis:
  node_timeout: 300                # Таймаут неактивности (сек)
  min_packets_for_service: 3       # Мин. пакетов для сервиса
  os_detection: true               # Определение ОС
  service_detection: true          # Обнаружение сервисов
```

### Веб-интерфейс

```yaml
web:
  host: "127.0.0.1"               # Хост (0.0.0.0 для внешнего доступа)
  port: 5000                       # Порт
  debug: true                      # Режим отладки
```

## REST API

### Endpoints

**GET /api/nodes**
Получить все узлы

```bash
curl http://127.0.0.1:5000/api/nodes
curl http://127.0.0.1:5000/api/nodes?active_only=false
```

**GET /api/nodes/<ip>**
Информация о конкретном узле

```bash
curl http://127.0.0.1:5000/api/nodes/192.168.1.100
```

**GET /api/services**
Все обнаруженные сервисы

```bash
curl http://127.0.0.1:5000/api/services
```

**GET /api/connections**
Сетевые соединения

```bash
curl http://127.0.0.1:5000/api/connections?limit=50
```

**GET /api/statistics**
Общая статистика

```bash
curl http://127.0.0.1:5000/api/statistics
```

**GET /api/search**
Поиск узлов

```bash
curl "http://127.0.0.1:5000/api/search?q=192.168"
```

**GET /api/graph**
Данные для графа сети

```bash
curl http://127.0.0.1:5000/api/graph
```

## Веб-интерфейс

### Вкладки

**Обнаруженные узлы**
- Список всех обнаруженных узлов
- Фильтрация по IP адресу
- Фильтрация по операционной системе
- Информация: IP, MAC, ОС, количество пакетов

**Активные сервисы**
- Список обнаруженных сервисов
- Фильтрация по IP адресу
- Фильтрация по порту
- Фильтрация по протоколу (TCP/UDP)

**Граф сети**
- Интерактивная визуализация топологии
- Цветовая кодировка по типу ОС
- Управление: масштабирование, перемещение
- Всплывающие подсказки

## База данных

### Схема

**Таблица nodes**
```sql
- id, ip_address, mac_address, hostname
- os_type, os_confidence, device_type
- first_seen, last_seen, packet_count, is_active
```

**Таблица services**
```sql
- id, node_id, port, protocol
- service_name, banner
- first_seen, last_seen, packet_count
```

**Таблица connections**
```sql
- id, source_ip, dest_ip
- source_port, dest_port, protocol
- packet_count, byte_count
- first_seen, last_seen
```

## Определение ОС

### Методы

**TTL анализ**
- Windows: 128
- Linux/Unix: 64
- Cisco IOS: 255

**TCP Window Size**
- Windows 7/8/10: 64240
- Linux (modern): 65535
- Windows (older): 8192

**TCP Options**
- Анализ MSS, SACK, Timestamps

## Обнаружение сервисов

### Известные порты

```
20/21   - FTP
22      - SSH/SFTP
23      - Telnet
25      - SMTP
53      - DNS
80      - HTTP
443     - HTTPS
3306    - MySQL
5432    - PostgreSQL
3389    - RDP
```

## Устранение неполадок

### Permission denied

```bash
# Запустите с sudo
sudo venv/bin/python main.py
```

### Interface not found

```bash
# Проверьте интерфейсы
ip a

# Обновите config.yaml
nano config/config.yaml
```

### Нет обнаруженных узлов

- Убедитесь в наличии трафика в сети
- Проверьте BPF фильтр
- Подождите 2-3 минуты

### Веб-интерфейс не открывается

```bash
# Проверьте порт
netstat -tulpn | grep 5000

# Проверьте логи
tail -f logs/inventnetwork.log
```

## Примеры использования

### Мониторинг локальной сети

```bash
# config.yaml
network:
  interface: "wlan0"
  exclude_ipv6: true
  bpf_filter: ""

# Запуск
sudo venv/bin/python main.py
```

### Анализ веб-трафика

```yaml
network:
  bpf_filter: "tcp port 80 or tcp port 443"
```

### Мониторинг конкретной подсети

```yaml
network:
  bpf_filter: "net 192.168.1.0/24"
```

### Экспорт данных

```bash
# Узлы в JSON
curl http://127.0.0.1:5000/api/nodes > nodes.json

# Сервисы в JSON
curl http://127.0.0.1:5000/api/services > services.json

# Статистика
curl http://127.0.0.1:5000/api/statistics > stats.json
```

## Требования

### Системные

- ОС: Kali Linux (или другой Linux)
- Python: 3.8+
- Права: root/sudo для захвата пакетов
- Память: 512 MB RAM минимум
- Диск: 100 MB свободного места

### Python зависимости

```
scapy>=2.5.0
flask>=2.3.0
pandas>=2.0.0
numpy>=1.24.0
pyyaml>=6.0
networkx>=3.1
```

