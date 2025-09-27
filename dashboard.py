#!/usr/bin/env python3
"""
Real-time Dashboard Service
Web dashboard for monitoring DDoS alerts and network statistics
"""

import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta
from collections import defaultdict, deque
from flask import Flask, render_template, jsonify
from flask_socketio import SocketIO, emit
from kafka import KafkaConsumer
import signal
import sys

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config['SECRET_KEY'] = 'ddos-dashboard-secret-key'
socketio = SocketIO(app, cors_allowed_origins="*")

class DashboardService:
    def __init__(self, bootstrap_servers: str = "localhost:9092"):
        self.bootstrap_servers = bootstrap_servers
        self.running = True
        
        # Data storage
        self.recent_alerts = deque(maxlen=100)
        self.alert_stats = defaultdict(int)
        self.traffic_stats = defaultdict(lambda: defaultdict(int))
        self.blocked_ips = set()
        
        # Real-time statistics
        self.stats_window = 300  # 5 minutes
        self.hourly_alerts = deque(maxlen=24)  # 24 hours
        self.minute_alerts = deque(maxlen=60)  # 60 minutes
        
        # Initialize consumers
        self.alert_consumer = None
        self.mitigation_consumer = None
        self.setup_kafka_consumers()
    
    def setup_kafka_consumers(self):
        """Setup Kafka consumers for different topics"""
        try:
            # Consumer for DDoS alerts
            self.alert_consumer = KafkaConsumer(
                'ddos_alerts',
                bootstrap_servers=self.bootstrap_servers,
                value_deserializer=lambda m: json.loads(m.decode('utf-8')),
                group_id='dashboard_alerts',
                auto_offset_reset='latest'
            )
            
            # Consumer for mitigation actions
            self.mitigation_consumer = KafkaConsumer(
                'mitigation',
                bootstrap_servers=self.bootstrap_servers,
                value_deserializer=lambda m: json.loads(m.decode('utf-8')),
                group_id='dashboard_mitigation',
                auto_offset_reset='latest'
            )
            
            logger.info("Kafka consumers initialized successfully")
            
        except Exception as e:
            logger.error(f"Error setting up Kafka consumers: {e}")
    
    def process_alert(self, alert_data):
        """Process incoming DDoS alert"""
        try:
            # Add timestamp if not present
            if 'processed_timestamp' not in alert_data:
                alert_data['processed_timestamp'] = datetime.now().isoformat()
            
            # Store recent alert
            self.recent_alerts.append(alert_data)
            
            # Update statistics
            src_ip = alert_data.get('src_ip', 'unknown')
            risk_level = alert_data.get('risk_level', 'unknown')
            
            self.alert_stats['total_alerts'] += 1
            self.alert_stats[f'risk_{risk_level}'] += 1
            self.alert_stats[f'ip_{src_ip}'] += 1
            
            # Update time-based statistics
            current_time = datetime.now()
            current_hour = current_time.hour
            current_minute = current_time.minute
            
            # Update hourly stats
            if len(self.hourly_alerts) == 0 or self.hourly_alerts[-1]['hour'] != current_hour:
                self.hourly_alerts.append({'hour': current_hour, 'count': 1})
            else:
                self.hourly_alerts[-1]['count'] += 1
            
            # Update minute stats
            if len(self.minute_alerts) == 0 or self.minute_alerts[-1]['minute'] != current_minute:
                self.minute_alerts.append({'minute': current_minute, 'count': 1})
            else:
                self.minute_alerts[-1]['count'] += 1
            
            # Emit real-time update to connected clients
            socketio.emit('new_alert', alert_data)
            socketio.emit('stats_update', self.get_dashboard_stats())
            
            logger.info(f"Processed alert from {src_ip} with risk level {risk_level}")
            
        except Exception as e:
            logger.error(f"Error processing alert: {e}")
    
    def process_mitigation(self, mitigation_data):
        """Process mitigation action"""
        try:
            action = mitigation_data.get('action', '')
            src_ip = mitigation_data.get('src_ip', '')
            
            if action == 'block_ip' and src_ip:
                self.blocked_ips.add(src_ip)
                mitigation_data['processed_timestamp'] = datetime.now().isoformat()
                
                # Emit real-time update
                socketio.emit('mitigation_action', mitigation_data)
                
                logger.info(f"IP {src_ip} has been blocked")
            
        except Exception as e:
            logger.error(f"Error processing mitigation: {e}")
    
    def get_dashboard_stats(self):
        """Get current dashboard statistics"""
        current_time = datetime.now()
        
        # Get recent alerts (last 5 minutes)
        recent_cutoff = current_time - timedelta(minutes=5)
        recent_alert_count = sum(1 for alert in self.recent_alerts 
                                if datetime.fromisoformat(alert.get('processed_timestamp', '1970-01-01')) > recent_cutoff)
        
        # Top attacking IPs
        ip_counts = defaultdict(int)
        for alert in self.recent_alerts:
            ip_counts[alert.get('src_ip', 'unknown')] += 1
        
        top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        
        # Risk level distribution
        risk_levels = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0}
        for alert in self.recent_alerts:
            risk = alert.get('risk_level', 'low')
            risk_levels[risk] += 1
        
        return {
            'total_alerts': len(self.recent_alerts),
            'recent_alerts': recent_alert_count,
            'blocked_ips': len(self.blocked_ips),
            'top_attacking_ips': top_ips,
            'risk_distribution': risk_levels,
            'hourly_stats': list(self.hourly_alerts),
            'minute_stats': list(self.minute_alerts),
            'last_update': current_time.isoformat()
        }
    
    def kafka_consumer_thread(self):
        """Background thread to consume Kafka messages"""
        while self.running:
            try:
                # Process alerts
                if self.alert_consumer:
                    for message in self.alert_consumer:
                        if not self.running:
                            break
                        self.process_alert(message.value)
                        
            except Exception as e:
                logger.error(f"Error in alert consumer thread: {e}")
                time.sleep(1)
    
    def mitigation_consumer_thread(self):
        """Background thread to consume mitigation messages"""
        while self.running:
            try:
                # Process mitigation actions
                if self.mitigation_consumer:
                    for message in self.mitigation_consumer:
                        if not self.running:
                            break
                        self.process_mitigation(message.value)
                        
            except Exception as e:
                logger.error(f"Error in mitigation consumer thread: {e}")
                time.sleep(1)
    
    def start_background_threads(self):
        """Start background threads for Kafka consumers"""
        alert_thread = threading.Thread(target=self.kafka_consumer_thread, daemon=True)
        mitigation_thread = threading.Thread(target=self.mitigation_consumer_thread, daemon=True)
        
        alert_thread.start()
        mitigation_thread.start()
        
        logger.info("Background consumer threads started")

# Global dashboard service instance
dashboard_service = DashboardService(
    bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
)

# Flask routes
@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('dashboard.html')

@app.route('/api/stats')
def get_stats():
    """API endpoint for dashboard statistics"""
    return jsonify(dashboard_service.get_dashboard_stats())

@app.route('/api/alerts')
def get_recent_alerts():
    """API endpoint for recent alerts"""
    return jsonify(list(dashboard_service.recent_alerts))

@app.route('/api/blocked_ips')
def get_blocked_ips():
    """API endpoint for blocked IPs"""
    return jsonify(list(dashboard_service.blocked_ips))

# SocketIO events
@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    logger.info('Client connected to dashboard')
    emit('stats_update', dashboard_service.get_dashboard_stats())

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    logger.info('Client disconnected from dashboard')

@socketio.on('request_stats')
def handle_stats_request():
    """Handle request for current statistics"""
    emit('stats_update', dashboard_service.get_dashboard_stats())

def create_dashboard_html():
    """Create the dashboard HTML template"""
    html_content = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DDoS Detection Dashboard</title>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/socket.io/4.0.0/socket.io.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/3.9.1/chart.min.js"></script>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { 
            font-family: 'Arial', sans-serif; 
            background: linear-gradient(135deg, #1e3c72 0%, #2a5298 100%);
            color: white;
            min-height: 100vh;
        }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
        .header { text-align: center; margin-bottom: 30px; }
        .header h1 { font-size: 2.5em; margin-bottom: 10px; text-shadow: 2px 2px 4px rgba(0,0,0,0.3); }
        .status { display: inline-block; padding: 5px 15px; border-radius: 20px; font-weight: bold; }
        .status.active { background: #28a745; }
        .status.alert { background: #dc3545; animation: pulse 1.5s infinite; }
        
        @keyframes pulse {
            0% { transform: scale(1); }
            50% { transform: scale(1.05); }
            100% { transform: scale(1); }
        }
        
        .dashboard-grid { 
            display: grid; 
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); 
            gap: 20px; 
            margin-bottom: 30px; 
        }
        
        .card { 
            background: rgba(255,255,255,0.1); 
            border-radius: 15px; 
            padding: 20px; 
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255,255,255,0.2);
            box-shadow: 0 8px 32px rgba(0,0,0,0.3);
        }
        
        .card h3 { 
            margin-bottom: 15px; 
            color: #fff; 
            border-bottom: 2px solid rgba(255,255,255,0.3);
            padding-bottom: 10px;
        }
        
        .stat-number { 
            font-size: 2.5em; 
            font-weight: bold; 
            text-align: center; 
            margin: 10px 0;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.5);
        }
        
        .risk-high { color: #ff6b6b; }
        .risk-medium { color: #ffa726; }
        .risk-low { color: #66bb6a; }
        .risk-critical { color: #d32f2f; animation: pulse 2s infinite; }
        
        .alert-item { 
            background: rgba(255,255,255,0.05); 
            margin: 10px 0; 
            padding: 15px; 
            border-radius: 8px; 
            border-left: 4px solid;
        }
        .alert-item.critical { border-left-color: #d32f2f; }
        .alert-item.high { border-left-color: #ff6b6b; }
        .alert-item.medium { border-left-color: #ffa726; }
        .alert-item.low { border-left-color: #66bb6a; }
        
        .chart-container { 
            position: relative; 
            height: 300px; 
            margin: 20px 0;
        }
        
        .ip-list { 
            max-height: 200px; 
            overflow-y: auto; 
        }
        
        .ip-item { 
            display: flex; 
            justify-content: space-between; 
            padding: 8px 0; 
            border-bottom: 1px solid rgba(255,255,255,0.1);
        }
        
        .blocked-ip { 
            background: rgba(220,53,69,0.2); 
            padding: 5px 10px; 
            margin: 5px 0; 
            border-radius: 5px;
            border-left: 3px solid #dc3545;
        }
        
        .connection-status { 
            position: fixed; 
            top: 20px; 
            right: 20px; 
            padding: 10px; 
            border-radius: 5px; 
            font-weight: bold;
        }
        .connected { background: #28a745; }
        .disconnected { background: #dc3545; }
        
        .footer { 
            text-align: center; 
            margin-top: 30px; 
            color: rgba(255,255,255,0.7);
        }
        
        @media (max-width: 768px) {
            .dashboard-grid { grid-template-columns: 1fr; }
            .container { padding: 10px; }
            .header h1 { font-size: 2em; }
        }
    </style>
</head>
<body>
    <div class="connection-status disconnected" id="connection-status">
        Disconnected
    </div>
    
    <div class="container">
        <div class="header">
            <h1>🛡️ DDoS Detection Dashboard</h1>
            <div class="status" id="system-status">System Active</div>
            <p>Real-time monitoring and threat detection</p>
        </div>
        
        <div class="dashboard-grid">
            <!-- Statistics Cards -->
            <div class="card">
                <h3>📊 Alert Statistics</h3>
                <div class="stat-number" id="total-alerts">0</div>
                <p>Total Alerts (Last Hour)</p>
                <div style="margin-top: 15px;">
                    <small>Recent (5 min): <span id="recent-alerts">0</span></small>
                </div>
            </div>
            
            <div class="card">
                <h3>🚫 Blocked IPs</h3>
                <div class="stat-number" id="blocked-count">0</div>
                <p>Currently Blocked</p>
            </div>
            
            <div class="card">
                <h3>⚠️ Risk Distribution</h3>
                <div id="risk-distribution">
                    <div>Critical: <span class="risk-critical" id="risk-critical">0</span></div>
                    <div>High: <span class="risk-high" id="risk-high">0</span></div>
                    <div>Medium: <span class="risk-medium" id="risk-medium">0</span></div>
                    <div>Low: <span class="risk-low" id="risk-low">0</span></div>
                </div>
            </div>
            
            <div class="card">
                <h3>🔝 Top Attacking IPs</h3>
                <div class="ip-list" id="top-ips">
                    <p>No data available</p>
                </div>
            </div>
        </div>
        
        <!-- Charts Section -->
        <div class="dashboard-grid">
            <div class="card">
                <h3>📈 Hourly Alert Trend</h3>
                <div class="chart-container">
                    <canvas id="hourly-chart"></canvas>
                </div>
            </div>
            
            <div class="card">
                <h3>⏱️ Minute-by-Minute</h3>
                <div class="chart-container">
                    <canvas id="minute-chart"></canvas>
                </div>
            </div>
        </div>
        
        <!-- Recent Alerts -->
        <div class="card">
            <h3>🚨 Recent Alerts</h3>
            <div id="recent-alerts-list">
                <p>No recent alerts</p>
            </div>
        </div>
        
        <!-- Blocked IPs -->
        <div class="card">
            <h3>🔒 Blocked IP Addresses</h3>
            <div id="blocked-ips-list">
                <p>No blocked IPs</p>
            </div>
        </div>
        
        <div class="footer">
            <p>Last updated: <span id="last-update">Never</span></p>
            <p>DDoS Detection Pipeline - Real-time Monitoring</p>
        </div>
    </div>

    <script>
        // Initialize Socket.IO connection
        const socket = io();
        
        // Connection status
        const connectionStatus = document.getElementById('connection-status');
        const systemStatus = document.getElementById('system-status');
        
        // Chart instances
        let hourlyChart = null;
        let minuteChart = null;
        
        // Initialize charts
        function initCharts() {
            // Hourly chart
            const hourlyCtx = document.getElementById('hourly-chart').getContext('2d');
            hourlyChart = new Chart(hourlyCtx, {
                type: 'line',
                data: {
                    labels: [],
                    datasets: [{
                        label: 'Alerts per Hour',
                        data: [],
                        borderColor: '#ff6b6b',
                        backgroundColor: 'rgba(255, 107, 107, 0.1)',
                        tension: 0.4,
                        fill: true
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { labels: { color: 'white' } } },
                    scales: {
                        x: { ticks: { color: 'white' }, grid: { color: 'rgba(255,255,255,0.1)' } },
                        y: { ticks: { color: 'white' }, grid: { color: 'rgba(255,255,255,0.1)' } }
                    }
                }
            });
            
            // Minute chart
            const minuteCtx = document.getElementById('minute-chart').getContext('2d');
            minuteChart = new Chart(minuteCtx, {
                type: 'bar',
                data: {
                    labels: [],
                    datasets: [{
                        label: 'Alerts per Minute',
                        data: [],
                        backgroundColor: 'rgba(255, 193, 7, 0.7)',
                        borderColor: '#ffc107',
                        borderWidth: 1
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { labels: { color: 'white' } } },
                    scales: {
                        x: { ticks: { color: 'white' }, grid: { color: 'rgba(255,255,255,0.1)' } },
                        y: { ticks: { color: 'white' }, grid: { color: 'rgba(255,255,255,0.1)' } }
                    }
                }
            });
        }
        
        // Socket event handlers
        socket.on('connect', function() {
            connectionStatus.textContent = 'Connected';
            connectionStatus.className = 'connection-status connected';
            systemStatus.className = 'status active';
            systemStatus.textContent = 'System Active';
            console.log('Connected to dashboard server');
        });
        
        socket.on('disconnect', function() {
            connectionStatus.textContent = 'Disconnected';
            connectionStatus.className = 'connection-status disconnected';
            systemStatus.className = 'status alert';
            systemStatus.textContent = 'Connection Lost';
            console.log('Disconnected from dashboard server');
        });
        
        socket.on('new_alert', function(alert) {
            console.log('New alert received:', alert);
            addAlertToList(alert);
            
            // Flash system status
            systemStatus.className = 'status alert';
            systemStatus.textContent = 'New Alert!';
            setTimeout(() => {
                systemStatus.className = 'status active';
                systemStatus.textContent = 'System Active';
            }, 3000);
        });
        
        socket.on('stats_update', function(stats) {
            console.log('Stats update received:', stats);
            updateDashboard(stats);
        });
        
        socket.on('mitigation_action', function(action) {
            console.log('Mitigation action:', action);
            if (action.action === 'block_ip') {
                addBlockedIP(action.src_ip);
            }
        });
        
        // Update dashboard with new statistics
        function updateDashboard(stats) {
            // Update basic stats
            document.getElementById('total-alerts').textContent = stats.total_alerts || 0;
            document.getElementById('recent-alerts').textContent = stats.recent_alerts || 0;
            document.getElementById('blocked-count').textContent = stats.blocked_ips || 0;
            
            // Update risk distribution
            const riskDist = stats.risk_distribution || {};
            document.getElementById('risk-critical').textContent = riskDist.critical || 0;
            document.getElementById('risk-high').textContent = riskDist.high || 0;
            document.getElementById('risk-medium').textContent = riskDist.medium || 0;
            document.getElementById('risk-low').textContent = riskDist.low || 0;
            
            // Update top attacking IPs
            updateTopIPs(stats.top_attacking_ips || []);
            
            // Update charts
            updateCharts(stats.hourly_stats || [], stats.minute_stats || []);
            
            // Update timestamp
            if (stats.last_update) {
                const timestamp = new Date(stats.last_update).toLocaleString();
                document.getElementById('last-update').textContent = timestamp;
            }
        }
        
        // Update top attacking IPs list
        function updateTopIPs(topIPs) {
            const container = document.getElementById('top-ips');
            if (topIPs.length === 0) {
                container.innerHTML = '<p>No data available</p>';
                return;
            }
            
            const html = topIPs.map(([ip, count]) => 
                `<div class="ip-item">
                    <span>${ip}</span>
                    <span style="color: #ff6b6b; font-weight: bold;">${count}</span>
                </div>`
            ).join('');
            
            container.innerHTML = html;
        }
        
        // Update charts
        function updateCharts(hourlyData, minuteData) {
            // Update hourly chart
            if (hourlyChart && hourlyData.length > 0) {
                hourlyChart.data.labels = hourlyData.map(d => `${d.hour}:00`);
                hourlyChart.data.datasets[0].data = hourlyData.map(d => d.count);
                hourlyChart.update();
            }
            
            // Update minute chart
            if (minuteChart && minuteData.length > 0) {
                minuteChart.data.labels = minuteData.map(d => `${d.minute}m`);
                minuteChart.data.datasets[0].data = minuteData.map(d => d.count);
                minuteChart.update();
            }
        }
        
        // Add alert to recent alerts list
        function addAlertToList(alert) {
            const container = document.getElementById('recent-alerts-list');
            
            const alertElement = document.createElement('div');
            alertElement.className = `alert-item ${alert.risk_level}`;
            
            const timestamp = new Date(alert.timestamp).toLocaleTimeString();
            const score = parseFloat(alert.detection_score).toFixed(3);
            
            alertElement.innerHTML = `
                <strong>${alert.src_ip}</strong> - Risk: ${alert.risk_level.toUpperCase()}
                <br>Score: ${score} | Time: ${timestamp}
                <br><small>Confidence: ${(alert.confidence * 100).toFixed(1)}%</small>
            `;
            
            // Add to top of list
            if (container.firstChild && container.firstChild.tagName) {
                container.insertBefore(alertElement, container.firstChild);
            } else {
                container.innerHTML = '';
                container.appendChild(alertElement);
            }
            
            // Keep only last 10 alerts visible
            while (container.children.length > 10) {
                container.removeChild(container.lastChild);
            }
        }
        
        // Add blocked IP to list
        function addBlockedIP(ip) {
            const container = document.getElementById('blocked-ips-list');
            
            const ipElement = document.createElement('div');
            ipElement.className = 'blocked-ip';
            ipElement.innerHTML = `
                <strong>${ip}</strong> - Blocked at ${new Date().toLocaleTimeString()}
            `;
            
            if (container.firstChild && container.firstChild.tagName) {
                container.insertBefore(ipElement, container.firstChild);
            } else {
                container.innerHTML = '';
                container.appendChild(ipElement);
            }
        }
        
        // Request initial stats
        function requestStats() {
            socket.emit('request_stats');
        }
        
        // Initialize everything
        document.addEventListener('DOMContentLoaded', function() {
            initCharts();
            requestStats();
            
            // Request stats every 10 seconds
            setInterval(requestStats, 10000);
        });
    </script>
</body>
</html>'''
    
    # Create templates directory
    os.makedirs('templates', exist_ok=True)
    with open('templates/dashboard.html', 'w') as f:
        f.write(html_content)

def main():
    # Create dashboard HTML template
    create_dashboard_html()
    
    # Setup signal handlers
    def signal_handler(signum, frame):
        logger.info("Received shutdown signal...")
        dashboard_service.running = False
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Start background threads
    dashboard_service.start_background_threads()
    
    # Start Flask app
    host = os.getenv('FLASK_HOST', '0.0.0.0')
    port = int(os.getenv('FLASK_PORT', '5000'))
    debug = os.getenv('FLASK_ENV', 'production') == 'development'
    
    logger.info(f"Starting dashboard server on {host}:{port}")
    socketio.run(app, host=host, port=port, debug=debug, allow_unsafe_werkzeug=True)

if __name__ == "__main__":
    main()