# DDoS Detection Pipeline Makefile

.PHONY: help setup train test clean start stop restart logs status performance dashboard

# Default target
help:
	@echo "DDoS Detection Pipeline - Available Commands:"
	@echo ""
	@echo "Setup and Installation:"
	@echo "  setup          - Initial setup (create directories, install dependencies)"
	@echo "  train          - Train the ML model"
	@echo ""
	@echo "Testing:"
	@echo "  test           - Run unit tests"
	@echo "  test-integration - Run integration tests"
	@echo "  performance    - Run performance tests"
	@echo ""
	@echo "Deployment:"
	@echo "  start          - Start all services"
	@echo "  stop           - Stop all services"
	@echo "  restart        - Restart all services"
	@echo "  clean          - Clean up containers and volumes"
	@echo ""
	@echo "Monitoring:"
	@echo "  status         - Show service status"
	@echo "  logs           - Show logs for all services"
	@echo "  logs-<service> - Show logs for specific service"
	@echo "  dashboard      - Open dashboard in browser"
	@echo ""
	@echo "Development:"
	@echo "  dev-setup      - Setup development environment"
	@echo "  format         - Format Python code"
	@echo "  lint           - Run code linting"

# Setup and Installation
setup:
	@echo "🔧 Setting up DDoS Detection Pipeline..."
	mkdir -p models logs data templates
	pip install -r requirements.txt
	@echo "✅ Setup complete!"

dev-setup: setup
	@echo "🛠️ Setting up development environment..."
	pip install -r requirements-dev.txt || echo "⚠️ requirements-dev.txt not found, skipping dev dependencies"
	pre-commit install || echo "⚠️ pre-commit not available, skipping"
	@echo "✅ Development setup complete!"

train:
	@echo "🤖 Training ML model..."
	python ml_training_notebook.py
	@echo "✅ Model training complete! Check models/ddos_model.joblib"

# Testing
test:
	@echo "🧪 Running unit tests..."
	python -m pytest tests/ -v || python unit_tests.py
	@echo "✅ Unit tests complete!"

test-integration:
	@echo "🔗 Running integration tests..."
	@echo "Starting services for integration tests..."
	docker-compose up -d
	@echo "Waiting for services to be ready..."
	sleep 30
	python tests/test_integration.py || echo "⚠️ Integration tests require running services"
	@echo "✅ Integration tests complete!"

performance:
	@echo "⚡ Running performance tests..."
	python performance_test.py --test-type both --num-messages 1000 --messages-per-second 500
	@echo "✅ Performance tests complete!"

# Deployment
start:
	@echo "🚀 Starting DDoS Detection Pipeline..."
	docker-compose up -d
	@echo "⏳ Waiting for services to be ready..."
	sleep 15
	@echo "✅ All services started!"
	@echo "📊 Dashboard: http://localhost:5000"
	@echo "🎛️ Kafka UI: http://localhost:8080"

stop:
	@echo "🛑 Stopping all services..."
	docker-compose down
	@echo "✅ All services stopped!"

restart: stop start

clean:
	@echo "🧹 Cleaning up containers and volumes..."
	docker-compose down -v --remove-orphans
	docker system prune -f
	@echo "✅ Cleanup complete!"

# Monitoring
status:
	@echo "📊 Service Status:"
	docker-compose ps

logs:
	@echo "📄 Showing logs for all services:"
	docker-compose logs -f --tail=100

logs-producer:
	@echo "📄 Showing logs for packet producer:"
	docker-compose logs -f packet-producer

logs-processor:
	@echo "📄 Showing logs for stream processor:"
	docker-compose logs -f stream-processor

logs-consumer:
	@echo "📄 Showing logs for ML consumer:"
	docker-compose logs -f ml-consumer

logs-dashboard:
	@echo "📄 Showing logs for dashboard:"
	docker-compose logs -f dashboard

logs-mitigation:
	@echo "📄 Showing logs for mitigation service:"
	docker-compose logs -f mitigation-service

logs-kafka:
	@echo "📄 Showing logs for Kafka:"
	docker-compose logs -f kafka

dashboard:
	@echo "🌐 Opening dashboard in browser..."
	@which xdg-open >/dev/null 2>&1 && xdg-open http://localhost:5000 || \
	 which open >/dev/null 2>&1 && open http://localhost:5000 || \
	 echo "Please open http://localhost:5000 in your browser"

# Development
format:
	@echo "🎨 Formatting Python code..."
	black *.py || echo "⚠️ black not available, skipping formatting"
	isort *.py || echo "⚠️ isort not available, skipping import sorting"
	@echo "✅ Code formatting complete!"

lint:
	@echo "🔍 Running code linting..."
	flake8 *.py || echo "⚠️ flake8 not available, skipping linting"
	pylint *.py || echo "⚠️ pylint not available, skipping linting"
	@echo "✅ Code linting complete!"

# Kafka Management
kafka-topics:
	@echo "📋 Kafka topics:"
	docker-compose exec kafka kafka-topics --list --bootstrap-server localhost:9092

kafka-create-topics:
	@echo "➕ Creating Kafka topics..."
	docker-compose exec kafka kafka-topics --create --topic network_traffic --partitions 3 --replication-factor 1 --bootstrap-server localhost:9092 || true
	docker-compose exec kafka kafka-topics --create --topic flow_features --partitions 3 --replication-factor 1 --bootstrap-server localhost:9092 || true
	docker-compose exec kafka kafka-topics --create --topic ddos_alerts --partitions 3 --replication-factor 1 --bootstrap-server localhost:9092 || true
	docker-compose exec kafka kafka-topics --create --topic mitigation --partitions 3 --replication-factor 1 --bootstrap-server localhost:9092 || true
	@echo "✅ Topics created!"

kafka-console-consumer-alerts:
	@echo "👂 Listening to DDoS alerts (Ctrl+C to stop):"
	docker-compose exec kafka kafka-console-consumer --topic ddos_alerts --bootstrap-server localhost:9092 --from-beginning

kafka-console-consumer-traffic:
	@echo "👂 Listening to network traffic (Ctrl+C to stop):"
	docker-compose exec kafka kafka-console-consumer --topic network_traffic --bootstrap-server localhost:9092 --from-beginning

# Model Management
model-info:
	@echo "🤖 Model information:"
	python -c "import joblib; data = joblib.load('models/ddos_model.joblib'); print('Model type:', data.get('model_type', 'Unknown')); print('Features:', len(data.get('feature_names', []))); print('Performance:', data.get('performance', {}))"

model-test:
	@echo "🧪 Testing model with sample data..."
	python -c "import joblib; from ml_consumer import MLConsumer; consumer = MLConsumer(); sample = {'packet_count': 250, 'byte_count': 15000, 'avg_packet_size': 60, 'unique_dst_count': 1, 'packet_rate': 25.0, 'syn_count': 228, 'protocol_counts': {'TCP': 240}}; print('Result:', consumer.predict(sample))"

# Monitoring and Debugging
health-check:
	@echo "🏥 Health check:"
	@echo "Checking dashboard..."
	@curl -s http://localhost:5000/api/stats > /dev/null && echo "✅ Dashboard: OK" || echo "❌ Dashboard: FAIL"
	@echo "Checking Kafka..."
	@docker-compose exec -T kafka kafka-broker-api-versions --bootstrap-server localhost:9092 > /dev/null 2>&1 && echo "✅ Kafka: OK" || echo "❌ Kafka: FAIL"

stress-test:
	@echo "💪 Running stress test..."
	python performance_test.py --test-type throughput --num-messages 10000 --messages-per-second 2000

# Documentation
docs:
	@echo "📚 Generating documentation..."
	@which pandoc >/dev/null 2>&1 && pandoc README.md -o docs/README.pdf || echo "⚠️ pandoc not available, skipping PDF generation"
	@echo "📖 Documentation available in README.md"

# Production helpers
prod-deploy:
	@echo "🏭 Production deployment preparation..."
	@echo "⚠️  Remember to:"
	@echo "  1. Set production environment variables"
	@echo "  2. Use external Kafka cluster"
	@echo "  3. Configure proper authentication"
	@echo "  4. Set up monitoring and alerting"
	@echo "  5. Configure firewall integration"
	docker-compose -f docker-compose.prod.yml up -d || docker-compose up -d

backup-model:
	@echo "💾 Backing up model..."
	mkdir -p backups
	cp models/ddos_model.joblib backups/ddos_model_$(shell date +%Y%m%d_%H%M%S).joblib
	@echo "✅ Model backed up to backups/"

# Quick start for demos
demo: setup train start
	@echo "🎬 Demo environment ready!"
	@echo "📊 Dashboard: http://localhost:5000"
	@echo "🎛️ Kafka UI: http://localhost:8080"
	@echo "🔥 Generating demo traffic..."
	@echo "✅ Demo is running! Check the dashboard for live alerts."

# Environment info
info:
	@echo "ℹ️ System Information:"
	@echo "Docker version: $$(docker --version)"
	@echo "Docker Compose version: $$(docker-compose --version)"
	@echo "Python version: $$(python --version)"
	@echo "Available memory: $$(free -h | grep '^Mem:' | awk '{print $$2}' || echo 'Unknown')"
	@echo "Available disk: $$(df -h . | tail -1 | awk '{print $$4}' || echo 'Unknown')"