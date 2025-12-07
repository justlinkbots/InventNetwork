"""
Веб-интерфейс и REST API для InventNetwork (Русская версия)
Предоставляет endpoints для запроса данных сетевой инвентаризации
"""

import logging
from flask import Flask, jsonify, render_template_string, request
from datetime import datetime
import json


class WebInterface:
    """Flask-based веб-интерфейс и REST API"""
    
    def __init__(self, database, node_detector, os_profiler, service_detector,
                 host='127.0.0.1', port=5000, debug=True):
        """
        Инициализация веб-интерфейса
        
        Args:
            database: Экземпляр InventoryDatabase
            node_detector: Экземпляр NodeDetector
            os_profiler: Экземпляр OSProfiler
            service_detector: Экземпляр ServiceDetector
            host: Хост сервера
            port: Порт сервера
            debug: Режим отладки
        """
        self.db = database
        self.node_detector = node_detector
        self.os_profiler = os_profiler
        self.service_detector = service_detector
        
        self.app = Flask(__name__)
        self.host = host
        self.port = port
        self.debug = debug
        
        self.logger = logging.getLogger(__name__)
        
        # Регистрация маршрутов
        self._register_routes()
    
    def _register_routes(self):
        """Регистрация Flask маршрутов"""
        
        @self.app.route('/')
        def index():
            """Главная панель управления"""
            return render_template_string(self._get_dashboard_html())
        
        @self.app.route('/api/nodes')
        def get_nodes():
            """Получить все узлы"""
            active_only = request.args.get('active_only', 'true').lower() == 'true'
            nodes = self.node_detector.get_all_nodes(active_only=active_only)
            return jsonify({
                'success': True,
                'count': len(nodes),
                'nodes': nodes
            })
        
        @self.app.route('/api/nodes/<ip>')
        def get_node(ip):
            """Получить конкретный узел по IP"""
            node = self.node_detector.get_node_by_ip(ip)
            if not node:
                return jsonify({
                    'success': False,
                    'error': 'Узел не найден'
                }), 404
            
            # Получить сервисы для этого узла
            services = self.service_detector.get_services_by_ip(ip)
            
            # Получить информацию об ОС
            os_info = self.os_profiler.get_os_info(ip)
            
            return jsonify({
                'success': True,
                'node': node,
                'services': services,
                'os_info': os_info
            })
        
        @self.app.route('/api/services')
        def get_services():
            """Получить все сервисы"""
            # Получить все узлы и их сервисы
            nodes = self.node_detector.get_all_nodes(active_only=True)
            all_services = []
            
            for node in nodes:
                services = self.db.get_services_by_node(node['id'])
                for service in services:
                    service['ip_address'] = node['ip_address']
                    all_services.append(service)
            
            return jsonify({
                'success': True,
                'count': len(all_services),
                'services': all_services
            })
        
        @self.app.route('/api/connections')
        def get_connections():
            """Получить сетевые соединения"""
            limit = request.args.get('limit', 100, type=int)
            connections = self.db.get_all_connections(limit=limit)
            
            return jsonify({
                'success': True,
                'count': len(connections),
                'connections': connections
            })
        
        @self.app.route('/api/statistics')
        def get_statistics():
            """Получить общую статистику"""
            db_stats = self.db.get_statistics()
            node_stats = self.node_detector.get_statistics()
            os_stats = self.os_profiler.get_statistics()
            service_stats = self.service_detector.get_statistics()
            service_summary = self.service_detector.get_service_summary()
            
            return jsonify({
                'success': True,
                'statistics': {
                    'database': db_stats,
                    'node_detector': node_stats,
                    'os_profiler': os_stats,
                    'service_detector': service_stats,
                    'service_summary': service_summary
                }
            })
        
        @self.app.route('/api/search')
        def search():
            """Поиск узлов по IP или MAC"""
            query = request.args.get('q', '').strip()
            if not query:
                return jsonify({
                    'success': False,
                    'error': 'Требуется параметр запроса'
                }), 400
            
            nodes = self.node_detector.get_all_nodes(active_only=False)
            results = []
            
            for node in nodes:
                if (query in node.get('ip_address', '') or 
                    query in node.get('mac_address', '') or
                    query in node.get('hostname', '')):
                    results.append(node)
            
            return jsonify({
                'success': True,
                'count': len(results),
                'results': results
            })
        
        @self.app.route('/api/graph')
        def get_graph():
            """Получить данные для графа сети"""
            nodes = self.node_detector.get_all_nodes(active_only=True)
            connections = self.db.get_all_connections(limit=500)
            
            # Подготовить узлы для графа
            graph_nodes = []
            for node in nodes:
                graph_nodes.append({
                    'id': node['ip_address'],
                    'label': node['ip_address'],
                    'title': f"IP: {node['ip_address']}<br>MAC: {node.get('mac_address', 'N/A')}<br>ОС: {node.get('os_type', 'Неизвестно')}",
                    'group': node.get('os_type', 'Unknown'),
                    'value': node.get('packet_count', 1)
                })
            
            # Подготовить связи для графа
            graph_edges = []
            for conn in connections:
                graph_edges.append({
                    'from': conn['source_ip'],
                    'to': conn['dest_ip'],
                    'value': conn['packet_count'],
                    'title': f"Пакетов: {conn['packet_count']}<br>Протокол: {conn['protocol']}"
                })
            
            return jsonify({
                'success': True,
                'nodes': graph_nodes,
                'edges': graph_edges
            })
    
    def _get_dashboard_html(self):
        """Получить HTML шаблон для панели управления"""
        return '''
<!DOCTYPE html>
<html lang="ru">
<head>
    <title>InventNetwork - Панель управления сетевой инвентаризацией</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <script type="text/javascript" src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #f5f5f5;
            min-height: 100vh;
            padding: 20px;
        }
        .container {
            max-width: 1600px;
            margin: 0 auto;
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 20px;
        }
        .stat-card {
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }
        .stat-card h3 {
            color: #333;
            font-size: 14px;
            text-transform: uppercase;
            margin-bottom: 10px;
        }
        .stat-card .value {
            font-size: 36px;
            font-weight: bold;
            color: #333;
        }
        .tabs {
            background: white;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            overflow: hidden;
        }
        .tab-buttons {
            display: flex;
            background: #f8f9fa;
            border-bottom: 2px solid #e9ecef;
        }
        .tab-button {
            flex: 1;
            padding: 15px 20px;
            background: none;
            border: none;
            cursor: pointer;
            font-size: 16px;
            font-weight: 500;
            color: #666;
            transition: all 0.3s;
        }
        .tab-button:hover {
            background: #e9ecef;
        }
        .tab-button.active {
            background: white;
            color: #000;
            border-bottom: 3px solid #000;
        }
        .tab-content {
            display: none;
            padding: 25px;
        }
        .tab-content.active {
            display: block;
        }
        .filters {
            display: flex;
            gap: 10px;
            margin-bottom: 20px;
            flex-wrap: wrap;
        }
        .filter-input {
            padding: 10px 15px;
            border: 1px solid #ddd;
            border-radius: 5px;
            font-size: 14px;
            flex: 1;
            min-width: 200px;
        }
        .filter-select {
            padding: 10px 15px;
            border: 1px solid #ddd;
            border-radius: 5px;
            font-size: 14px;
            background: white;
            cursor: pointer;
        }
        .btn {
            padding: 10px 20px;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            font-size: 14px;
            font-weight: 500;
            transition: all 0.3s;
        }
        .btn-primary {
            background: #000;
            color: white;
        }
        .btn-primary:hover {
            background: #333;
        }
        .btn-secondary {
            background: #6c757d;
            color: white;
        }
        .btn-secondary:hover {
            background: #5a6268;
        }
        .node-list, .service-list {
            max-height: 500px;
            overflow-y: auto;
        }
        .node-item, .service-item {
            padding: 15px;
            border-bottom: 1px solid #f0f0f0;
            transition: background 0.2s;
        }
        .node-item:hover, .service-item:hover {
            background: #f8f9fa;
        }
        .node-item:last-child, .service-item:last-child {
            border-bottom: none;
        }
        .node-ip {
            font-weight: bold;
            color: #333;
            font-size: 16px;
        }
        .node-mac {
            color: #666;
            font-size: 14px;
            margin-top: 5px;
        }
        .node-os {
            display: inline-block;
            background: #333;
            color: white;
            padding: 3px 10px;
            border-radius: 12px;
            font-size: 12px;
            margin-top: 5px;
        }
        .service-port {
            font-weight: bold;
            color: #000;
        }
        .loading {
            text-align: center;
            padding: 40px;
            color: #666;
        }
        #network-graph {
            width: 100%;
            height: 600px;
            border: 1px solid #ddd;
            border-radius: 5px;
            background: white;
        }
        .graph-controls {
            margin-bottom: 15px;
            display: flex;
            gap: 10px;
        }
        @media (max-width: 768px) {
            .filters {
                flex-direction: column;
            }
            .filter-input {
                min-width: 100%;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="stats-grid">
            <div class="stat-card">
                <h3>Активные узлы</h3>
                <div class="value" id="stat-nodes">-</div>
            </div>
            <div class="stat-card">
                <h3>Всего сервисов</h3>
                <div class="value" id="stat-services">-</div>
            </div>
            <div class="stat-card">
                <h3>Соединения</h3>
                <div class="value" id="stat-connections">-</div>
            </div>
            <div class="stat-card">
                <h3>Захвачено пакетов</h3>
                <div class="value" id="stat-packets">-</div>
            </div>
        </div>
        
        <div class="tabs">
            <div class="tab-buttons">
                <button class="tab-button active" onclick="switchTab('nodes')">📡 Обнаруженные узлы</button>
                <button class="tab-button" onclick="switchTab('services')">🔌 Активные сервисы</button>
                <button class="tab-button" onclick="switchTab('graph')">🕸️ Граф сети</button>
            </div>
            
            <div id="nodes-tab" class="tab-content active">
                <div class="filters">
                    <input type="text" class="filter-input" id="filter-ip" placeholder="Фильтр по IP адресу...">
                    <select class="filter-select" id="filter-os">
                        <option value="">Все ОС</option>
                        <option value="Linux">Linux</option>
                        <option value="Windows">Windows</option>
                        <option value="MacOS">MacOS</option>
                        <option value="Unknown">Неизвестно</option>
                    </select>
                    <button class="btn btn-primary" onclick="applyFilters()">🔍 Применить фильтры</button>
                    <button class="btn btn-secondary" onclick="resetFilters()">🔄 Сбросить</button>
                </div>
                <div id="nodes-container" class="node-list">
                    <div class="loading">Загрузка узлов...</div>
                </div>
            </div>
            
            <div id="services-tab" class="tab-content">
                <div class="filters">
                    <input type="text" class="filter-input" id="filter-service-ip" placeholder="Фильтр по IP...">
                    <input type="text" class="filter-input" id="filter-port" placeholder="Фильтр по порту...">
                    <select class="filter-select" id="filter-protocol">
                        <option value="">Все протоколы</option>
                        <option value="TCP">TCP</option>
                        <option value="UDP">UDP</option>
                    </select>
                    <button class="btn btn-primary" onclick="applyServiceFilters()">🔍 Применить фильтры</button>
                    <button class="btn btn-secondary" onclick="resetServiceFilters()">🔄 Сбросить</button>
                </div>
                <div id="services-container" class="service-list">
                    <div class="loading">Загрузка сервисов...</div>
                </div>
            </div>
            
            <div id="graph-tab" class="tab-content">
                <div class="graph-controls">
                    <button class="btn btn-primary" onclick="loadGraph()">🔄 Обновить граф</button>
                    <button class="btn btn-secondary" onclick="fitGraph()">🔍 Подогнать размер</button>
                </div>
                <div id="network-graph"></div>
            </div>
        </div>
    </div>
    
    <script>
        let allNodes = [];
        let allServices = [];
        let network = null;
        
        function switchTab(tabName) {
            // Скрыть все вкладки
            document.querySelectorAll('.tab-content').forEach(tab => {
                tab.classList.remove('active');
            });
            document.querySelectorAll('.tab-button').forEach(btn => {
                btn.classList.remove('active');
            });
            
            // Показать выбранную вкладку
            document.getElementById(tabName + '-tab').classList.add('active');
            event.target.classList.add('active');
            
            // Загрузить данные для графа при переключении
            if (tabName === 'graph' && !network) {
                loadGraph();
            }
        }
        
        async function loadStatistics() {
            try {
                const response = await fetch('/api/statistics');
                const data = await response.json();
                
                if (data.success) {
                    const stats = data.statistics;
                    document.getElementById('stat-nodes').textContent = stats.database.active_nodes;
                    document.getElementById('stat-services').textContent = stats.database.total_services;
                    document.getElementById('stat-connections').textContent = stats.database.total_connections;
                    document.getElementById('stat-packets').textContent = stats.database.total_packets;
                }
            } catch (error) {
                console.error('Ошибка загрузки статистики:', error);
            }
        }
        
        async function loadNodes() {
            try {
                const response = await fetch('/api/nodes');
                const data = await response.json();
                
                if (data.success) {
                    allNodes = data.nodes;
                    displayNodes(allNodes);
                }
            } catch (error) {
                console.error('Ошибка загрузки узлов:', error);
                document.getElementById('nodes-container').innerHTML = 
                    '<div class="loading">Ошибка загрузки узлов</div>';
            }
        }
        
        function displayNodes(nodes) {
            const container = document.getElementById('nodes-container');
            
            if (nodes.length > 0) {
                container.innerHTML = nodes.map(node => `
                    <div class="node-item">
                        <div class="node-ip">${node.ip_address}</div>
                        <div class="node-mac">${node.mac_address || 'MAC неизвестен'}</div>
                        ${node.os_type ? `<span class="node-os">${node.os_type} (${node.os_confidence}%)</span>` : ''}
                        <div class="node-mac">Пакетов: ${node.packet_count}</div>
                    </div>
                `).join('');
            } else {
                container.innerHTML = '<div class="loading">Узлы не обнаружены</div>';
            }
        }
        
        function applyFilters() {
            const ipFilter = document.getElementById('filter-ip').value.toLowerCase();
            const osFilter = document.getElementById('filter-os').value;
            
            let filtered = allNodes;
            
            if (ipFilter) {
                filtered = filtered.filter(node => 
                    node.ip_address.toLowerCase().includes(ipFilter)
                );
            }
            
            if (osFilter) {
                filtered = filtered.filter(node => 
                    (node.os_type || 'Unknown') === osFilter
                );
            }
            
            displayNodes(filtered);
        }
        
        function resetFilters() {
            document.getElementById('filter-ip').value = '';
            document.getElementById('filter-os').value = '';
            displayNodes(allNodes);
        }
        
        async function loadServices() {
            try {
                const response = await fetch('/api/services');
                const data = await response.json();
                
                if (data.success) {
                    allServices = data.services;
                    displayServices(allServices);
                }
            } catch (error) {
                console.error('Ошибка загрузки сервисов:', error);
                document.getElementById('services-container').innerHTML = 
                    '<div class="loading">Ошибка загрузки сервисов</div>';
            }
        }
        
        function displayServices(services) {
            const container = document.getElementById('services-container');
            
            if (services.length > 0) {
                container.innerHTML = services.map(service => `
                    <div class="service-item">
                        <div>
                            <span class="service-port">${service.port}/${service.protocol}</span>
                            - ${service.service_name || 'Неизвестно'}
                        </div>
                        <div class="node-mac">${service.ip_address}</div>
                        <div class="node-mac">Пакетов: ${service.packet_count}</div>
                    </div>
                `).join('');
            } else {
                container.innerHTML = '<div class="loading">Сервисы не обнаружены</div>';
            }
        }
        
        function applyServiceFilters() {
            const ipFilter = document.getElementById('filter-service-ip').value.toLowerCase();
            const portFilter = document.getElementById('filter-port').value;
            const protocolFilter = document.getElementById('filter-protocol').value;
            
            let filtered = allServices;
            
            if (ipFilter) {
                filtered = filtered.filter(service => 
                    service.ip_address.toLowerCase().includes(ipFilter)
                );
            }
            
            if (portFilter) {
                filtered = filtered.filter(service => 
                    service.port.toString().includes(portFilter)
                );
            }
            
            if (protocolFilter) {
                filtered = filtered.filter(service => 
                    service.protocol === protocolFilter
                );
            }
            
            displayServices(filtered);
        }
        
        function resetServiceFilters() {
            document.getElementById('filter-service-ip').value = '';
            document.getElementById('filter-port').value = '';
            document.getElementById('filter-protocol').value = '';
            displayServices(allServices);
        }
        
        async function loadGraph() {
            try {
                const response = await fetch('/api/graph');
                const data = await response.json();
                
                if (data.success) {
                    const container = document.getElementById('network-graph');
                    
                    const nodes = new vis.DataSet(data.nodes);
                    const edges = new vis.DataSet(data.edges);
                    
                    const graphData = {
                        nodes: nodes,
                        edges: edges
                    };
                    
                    const options = {
                        nodes: {
                            shape: 'dot',
                            size: 16,
                            font: {
                                size: 14,
                                color: '#333'
                            },
                            borderWidth: 2,
                            shadow: true
                        },
                        edges: {
                            width: 2,
                            color: {
                                color: '#848484',
                                highlight: '#000'
                            },
                            smooth: {
                                type: 'continuous'
                            },
                            arrows: {
                                to: {
                                    enabled: true,
                                    scaleFactor: 0.5
                                }
                            }
                        },
                        groups: {
                            'Linux': {
                                color: {
                                    background: '#FFA500',
                                    border: '#FF8C00'
                                }
                            },
                            'Windows': {
                                color: {
                                    background: '#00BFFF',
                                    border: '#0080FF'
                                }
                            },
                            'MacOS': {
                                color: {
                                    background: '#A9A9A9',
                                    border: '#808080'
                                }
                            },
                            'Unknown': {
                                color: {
                                    background: '#90EE90',
                                    border: '#32CD32'
                                }
                            }
                        },
                        physics: {
                            stabilization: false,
                            barnesHut: {
                                gravitationalConstant: -30000,
                                springConstant: 0.001,
                                springLength: 200
                            }
                        },
                        interaction: {
                            hover: true,
                            tooltipDelay: 100
                        }
                    };
                    
                    network = new vis.Network(container, graphData, options);
                }
            } catch (error) {
                console.error('Ошибка загрузки графа:', error);
            }
        }
        
        function fitGraph() {
            if (network) {
                network.fit();
            }
        }
        
        // Начальная загрузка
        loadStatistics();
        loadNodes();
        loadServices();
        
        // Автообновление каждые 5 секунд
        setInterval(() => {
            loadStatistics();
            loadNodes();
            loadServices();
        }, 5000);
    </script>
</body>
</html>
        '''
    
    def run(self):
        """Запуск Flask сервера"""
        self.logger.info(f"Запуск веб-интерфейса на http://{self.host}:{self.port}")
        self.app.run(host=self.host, port=self.port, debug=self.debug, use_reloader=False)
