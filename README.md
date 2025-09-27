# CloudLayer - Real-time DDoS Detection Pipeline

A comprehensive, cloud-native DDoS detection system built with Apache Kafka, machine learning, and real-time stream processing. This project provides end-to-end DDoS attack detection, mitigation, and monitoring capabilities.

## 🚀 Features

- **Real-time Stream Processing**: High-throughput packet analysis using Apache Kafka
- **Machine Learning Detection**: Advanced ML models (Random Forest, XGBoost) for accurate DDoS classification
- **Automated Mitigation**: Intelligent response system for blocking malicious traffic
- **Interactive Dashboard**: Real-time monitoring and visualization of network traffic
- **Scalable Architecture**: Containerized microservices for cloud deployment
- **Performance Testing**: Built-in load testing and performance benchmarking
- **Comprehensive Logging**: Detailed logging and monitoring capabilities

## 🏗️ Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│  Packet Producer │───▶│  Stream Processor│───▶│   ML Consumer   │
│   (Simulated)    │    │   (Kafka)       │    │  (Detection)    │
└─────────────────┘    └─────────────────┘    └─────────────────┘
                                │                        │
                                ▼                        ▼
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│    Dashboard    │◀───│  Apache Kafka   │───▶│ Mitigation Svc  │
│  (Monitoring)   │    │   (Message Bus) │    │  (Response)     │
└─────────────────┘    └─────────────────┘    └─────────────────┘
```

## 📋 Prerequisites

- **Python 3.8+**
- **Apache Kafka** (included in Docker setup)
- **Docker & Docker Compose** (for containerized deployment)
- **Git** (for version control)

## 🛠️ Quick Setup

### Option 1: Windows Batch Setup (Recommended)

```bash
# Clone the repository
git clone https://github.com/soham164/cloudlayer.git
cd cloudlayer

# Run the automated setup
setup.bat
```

### Option 2: Manual Setup

#### 1. Clone and Setup Environment

```bash
# Clone the repository
git clone https://github.com/soham164/cloudlayer.git
cd cloudlayer

# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

#### 2. Start Kafka Infrastructure

```bash
# Start Kafka and Zookeeper using Docker
docker-compose up -d

# Verify Kafka is running
docker-compose ps
```

#### 3. Train ML Models

```bash
# Train the DDoS detection models
python ml_training_notebook.py
```

#### 4. Start the Pipeline Components

Open separate terminals for each component:

```bash
# Terminal 1: Start stream processor
python stream_processor.py

# Terminal 2: Start ML consumer
python ml_consumer.py

# Terminal 3: Start mitigation service
python mitigation_service.py

# Terminal 4: Start dashboard
python dashboard.py

# Terminal 5: Start packet producer (simulation)
python packet_producer.py
```

## 🐳 Docker Deployment

### Build and Run All Services

```bash
# Build all Docker images
docker-compose build

# Start all services
docker-compose up -d

# View logs
docker-compose logs -f

# Stop all services
docker-compose down
```

### Individual Service Management

```bash
# Start specific services
docker-compose up -d kafka zookeeper
docker-compose up -d processor consumer

# Scale services
docker-compose up -d --scale processor=3 --scale consumer=2
```

## 📊 Usage

### 1. Access the Dashboard

Open your browser and navigate to:
```
http://localhost:5000
```

The dashboard provides:
- Real-time traffic monitoring
- DDoS detection alerts
- Performance metrics
- System health status

### 2. Monitor Detection

Watch the console outputs for:
- **Stream Processor**: Packet processing statistics
- **ML Consumer**: Detection results and confidence scores
- **Mitigation Service**: Automated response actions

### 3. Performance Testing

```bash
# Run performance benchmarks
python performance_test.py

# Run unit tests
python unit_tests.py
```

## 🧠 Machine Learning Models

### Supported Algorithms

- **Random Forest**: Ensemble method for robust classification
- **XGBoost**: Gradient boosting for high-performance detection
- **Logistic Regression**: Linear baseline model
- **SVM**: Support Vector Machine for complex decision boundaries

### Feature Engineering

The system extracts 22 key features from network flows:

- **Volume Features**: packet_count, byte_count, packet_rate, byte_rate
- **Size Features**: avg_packet_size, min_packet_size, max_packet_size, std_packet_size
- **Protocol Features**: tcp_count, udp_count, icmp_count, protocol_diversity
- **Behavioral Features**: syn_ratio, dst_diversity, port_entropy
- **Network Features**: avg_ttl, unique_dst_count, unique_dst_ports
- **Flag Features**: syn_count, ack_count, rst_count, fin_count

### Model Performance

Current model achieves:
- **AUC Score**: >0.95
- **Precision**: >0.93
- **Recall**: >0.94
- **F1-Score**: >0.93

## 📁 Project Structure

```
cloudlayer/
├── 📄 README.md                 # Project documentation
├── 📄 requirements.txt          # Python dependencies
├── 📄 setup.bat                 # Windows setup script
├── 📄 docker-compose.yml        # Docker orchestration
├── 📄 Makefile                  # Build automation
│
├── 🐍 Core Components
│   ├── packet_producer.py       # Network packet simulation
│   ├── stream_processor.py      # Kafka stream processing
│   ├── ml_consumer.py           # ML-based detection
│   ├── mitigation_service.py    # Automated response
│   └── dashboard.py             # Web monitoring interface
│
├── 🧠 Machine Learning
│   ├── ml_training_notebook.py  # Model training pipeline
│   └── models/                  # Trained ML models
│       ├── ddos_model.joblib    # Serialized model
│       └── feature_names.txt    # Feature definitions
│
├── 🧪 Testing & Performance
│   ├── performance_test.py      # Performance benchmarks
│   └── unit_tests.py           # Unit test suite
│
├── 🐳 Docker Configuration
│   ├── Dockerfile.producer      # Producer service
│   ├── Dockerfile.processor     # Stream processor
│   ├── Dockerfile.consumer      # ML consumer
│   ├── Dockerfile.mitigation    # Mitigation service
│   └── Dockerfile.dashboard     # Dashboard service
│
└── 📁 Data & Logs
    ├── data/                    # Dataset storage
    ├── logs/                    # Application logs
    ├── configs/                 # Configuration files
    ├── templates/               # Dashboard templates
    └── backups/                 # Model backups
```

## ⚙️ Configuration

### Kafka Configuration

Default Kafka settings in `docker-compose.yml`:
- **Bootstrap Servers**: localhost:9092
- **Topics**: network-flows, ddos-alerts, mitigation-actions
- **Partitions**: 3 per topic
- **Replication Factor**: 1

### ML Model Configuration

Modify model parameters in `ml_training_notebook.py`:
```python
# Model hyperparameters
models = {
    'Random Forest': RandomForestClassifier(n_estimators=100, random_state=42),
    'XGBoost': XGBClassifier(random_state=42, eval_metric='logloss'),
    # Add more models...
}

# Detection threshold
DETECTION_THRESHOLD = 0.7  # Adjust based on precision/recall requirements
```

## 🔧 Troubleshooting

### Common Issues

1. **Kafka Connection Error**
   ```bash
   # Check if Kafka is running
   docker-compose ps
   
   # Restart Kafka services
   docker-compose restart kafka zookeeper
   ```

2. **Python Import Errors**
   ```bash
   # Reinstall dependencies
   pip install -r requirements.txt --force-reinstall
   ```

3. **Model Loading Issues**
   ```bash
   # Retrain models
   python ml_training_notebook.py
   ```

4. **Port Conflicts**
   ```bash
   # Check port usage
   netstat -an | findstr :9092  # Kafka
   netstat -an | findstr :5000  # Dashboard
   ```

### Performance Optimization

- **Increase Kafka Partitions**: For higher throughput
- **Tune JVM Settings**: Optimize Kafka broker performance
- **Scale Consumers**: Add more ML consumer instances
- **Batch Processing**: Adjust batch sizes for optimal performance

## 📈 Monitoring & Metrics

### Key Metrics

- **Throughput**: Messages processed per second
- **Latency**: End-to-end detection latency
- **Accuracy**: Model prediction accuracy
- **False Positive Rate**: Legitimate traffic blocked
- **Resource Usage**: CPU, memory, disk utilization

### Logging

Logs are stored in the `logs/` directory:
- `stream_processor.log`: Stream processing events
- `ml_consumer.log`: ML detection results
- `mitigation.log`: Response actions
- `dashboard.log`: Web interface events

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **Apache Kafka** for stream processing capabilities
- **Scikit-learn & XGBoost** for machine learning frameworks
- **Flask & Socket.IO** for real-time web dashboard
- **Docker** for containerization support

## 📞 Support

For questions, issues, or contributions:

- **GitHub Issues**: [Create an issue](https://github.com/soham164/cloudlayer/issues)
- **Documentation**: Check this README and inline code comments
- **Performance**: Run `performance_test.py` for benchmarking

---

**Built with ❤️ for cybersecurity and cloud infrastructure**