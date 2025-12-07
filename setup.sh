#!/bin/bash

# Скрипт установки InventNetwork для Kali Linux
# Этот скрипт автоматизирует процесс установки и настройки

set -e

echo "╔═══════════════════════════════════════════════════════════╗"
echo "║                                                           ║"
echo "║              Скрипт установки InventNetwork               ║"
echo "║         Система обнаружения сетевых ресурсов              ║"
echo "║                                                           ║"
echo "╚═══════════════════════════════════════════════════════════╝"
echo ""

# Проверка запуска от root
if [ "$EUID" -ne 0 ]; then 
    echo "  Внимание: Некоторые операции могут требовать прав root"
    echo "   Рассмотрите запуск с: sudo ./setup.sh"
    echo ""
fi

# Проверка версии Python
echo " Проверка версии Python..."
PYTHON_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
REQUIRED_VERSION="3.8"

if [ "$(printf '%s\n' "$REQUIRED_VERSION" "$PYTHON_VERSION" | sort -V | head -n1)" != "$REQUIRED_VERSION" ]; then 
    echo " Требуется Python 3.8 или выше. Найдена версия: $PYTHON_VERSION"
    exit 1
fi
echo " Обнаружен Python $PYTHON_VERSION"
echo ""

# Проверка установки pip
echo " Проверка pip..."
if ! command -v pip3 &> /dev/null; then
    echo " pip3 не найден. Установка..."
    sudo apt-get update
    sudo apt-get install -y python3-pip
fi
echo " pip3 доступен"
echo ""

# Установка системных зависимостей
echo " Установка системных зависимостей..."
sudo apt-get update
sudo apt-get install -y \
    python3-dev \
    libpcap-dev \
    tcpdump \
    net-tools

echo " Системные зависимости установлены"
echo ""

# Создание виртуального окружения
echo " Создание виртуального окружения..."
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo " Виртуальное окружение создано"
else
    echo "  Виртуальное окружение уже существует"
fi
echo ""

# Активация виртуального окружения и установка Python-пакетов
echo " Установка Python-зависимостей..."
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
echo " Python-зависимости установлены"
echo ""

# Создание необходимых каталогов
echo " Создание каталогов..."
mkdir -p data
mkdir -p logs
echo " Каталоги созданы"
echo ""

# Проверка сетевых интерфейсов
echo " Доступные сетевые интерфейсы:"
ip -br addr | grep -v "lo" | awk '{print "   - " $1 " (" $3 ")"}'
echo ""

# Запрос настройки интерфейса
read -p " Введите сетевой интерфейс для мониторинга (по умолчанию: eth0): " INTERFACE
INTERFACE=${INTERFACE:-eth0}

# Обновление конфигурационного файла
echo "  Обновление конфигурации..."
sed -i "s/interface: \"eth0\"/interface: \"$INTERFACE\"/" config/config.yaml
echo " Конфигурация обновлена с интерфейсом: $INTERFACE"
echo ""

# Установка прав
echo " Установка прав доступа..."
chmod +x main.py
chmod +x setup.sh
echo " Права доступа установлены"
echo ""

# Тестирование установки
echo " Тестирование установки..."
if venv/bin/python -c "import scapy, flask, pandas, numpy, yaml; print('Все импорты успешны')" 2>/dev/null; then
    echo " Все зависимости работают корректно"
else
    echo "  Внимание: Некоторые зависимости могут быть установлены неправильно"
fi
echo ""

# Вывод сообщения о завершении
echo "╔═══════════════════════════════════════════════════════════╗"
echo "║                                                           ║"
echo "║                 Установка завершена!                      ║"
echo "║                                                           ║"
echo "╚═══════════════════════════════════════════════════════════╝"
echo ""
echo " Следующие шаги:"
echo ""
echo "1. Проверьте конфигурацию:"
echo "   nano config/config.yaml"
echo ""
echo "2. Запустите InventNetwork (требуются права root):"
echo "   sudo venv/bin/python main.py"
echo ""
echo "3. Откройте веб-интерфейс:"
echo "   http://127.0.0.1:5000"
echo ""
echo "4. Просмотр логов:"
echo "   tail -f logs/inventnetwork.log"
echo ""
echo " Для получения дополнительной информации см. README.md"
echo ""
echo "  Помните: Всегда получайте разрешение перед мониторингом сетевого трафика!"
echo ""