#!/usr/bin/env python3
"""
ML Consumer Service
Consumes flow features and performs DDoS detection using trained ML model
"""

import json
import time
import logging
import os
import pickle
import joblib
import numpy as np
from datetime import datetime
from typing import Dict, Any, List, Optional
from kafka import KafkaConsumer, KafkaProducer
import threading
import signal
import sys
from dataclasses import dataclass, asdict

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@dataclass
class DDoSAlert:
    """Data class for DDoS detection alerts"""
    src_ip: str
    detection_score: float
    prediction: int  # 0=normal, 1=ddos
    window_start: str
    window_end: str
    features: Dict[str, Any]
    timestamp: str
    confidence: float
    risk_level: str  # low, medium, high, critical

class MLConsumer:
    def __init__(self, 
                 bootstrap_servers: str = "localhost:9092",
                 input_topic: str = "flow_features",
                 alert_topic: str = "ddos_alerts",
                 model_path: str = "models/ddos_model.joblib",
                 detection_threshold: float = 0.7):
        
        self.bootstrap_servers = bootstrap_servers
        self.input_topic = input_topic
        self.alert_topic = alert_topic
        self.model_path = model_path
        self.detection_threshold = detection_threshold
        self.running = True
        
        # Load ML model
        self.model = None
        self.feature_scaler = None
        self.feature_names = None
        self.load_model()
        
        # Performance tracking
        self.prediction_times = []
        self.predictions_count = 0
        
        # Initialize Kafka consumer
        self.consumer = KafkaConsumer(
            input_topic,
            bootstrap_servers=bootstrap_servers,
            value_deserializer=lambda m: json.loads(m.decode('utf-8')),
            group_id='ml_consumer',
            auto_offset_reset='latest',
            enable_auto_commit=True,
            session_timeout_ms=30000,
            heartbeat_interval_ms=10000
        )
        
        # Initialize Kafka producer
        self.producer = KafkaProducer(
            bootstrap_servers=bootstrap_servers,
            value_serializer=lambda x: json.dumps(x).encode('utf-8'),
            acks='all',
            retries=3,
            batch_size=16384,
            linger_ms=5
        )
        
        logger.info(f"MLConsumer initialized - Threshold: {detection_threshold}")
    
    def load_model(self):
        """Load the trained ML model and preprocessing components"""
        try:
            if os.path.exists(self.model_path):
                # Load model using joblib
                model_data = joblib.load(self.model_path)
                
                if isinstance(model_data, dict):
                    self.model = model_data.get('model')
                    self.feature_scaler = model_data.get('scaler')
                    self.feature_names = model_data.get('feature_names', [])
                else:
                    # If it's just the model
                    self.model = model_data
                    self.feature_scaler = None
                    self.feature_names = []
                
                logger.info(f"Model loaded successfully from {self.model_path}")
                logger.info(f"Expected features: {len(self.feature_names)}")
                
            else:
                logger.warning(f"Model file not found: {self.model_path}")
                logger.info("Creating a simple rule-based detector as fallback")
                self.model = None
                
        except Exception as e:
            logger.error(f"Error loading model: {e}")
            self.model = None
    
    def extract_feature_vector(self, flow_features: Dict[str, Any]) -> Optional[np.ndarray]:
        """Extract numerical feature vector from flow features"""
        try:
            # Define the feature extraction order (should match training)
            features = []
            
            # Basic flow statistics
            features.append(flow_features.get('packet_count', 0))
            features.append(flow_features.get('byte_count', 0))
            features.append(flow_features.get('avg_packet_size', 0))
            features.append(flow_features.get('unique_dst_count', 0))
            features.append(flow_features.get('unique_dst_ports', 0))
            features.append(flow_features.get('packet_rate', 0))
            features.append(flow_features.get('byte_rate', 0))
            features.append(flow_features.get('avg_ttl', 64))
            features.append(flow_features.get('min_packet_size', 0))
            features.append(flow_features.get('max_packet_size', 0))
            features.append(flow_features.get('std_packet_size', 0))
            features.append(flow_features.get('port_entropy', 0))
            features.append(flow_features.get('protocol_diversity', 0))
            
            # Protocol counts (one-hot encoding for common protocols)
            protocol_counts = flow_features.get('protocol_counts', {})
            features.append(protocol_counts.get('TCP', 0))
            features.append(protocol_counts.get('UDP', 0))
            features.append(protocol_counts.get('ICMP', 0))
            
            # TCP flag counts
            features.append(flow_features.get('syn_count', 0))
            features.append(flow_features.get('ack_count', 0))
            features.append(flow_features.get('rst_count', 0))
            features.append(flow_features.get('fin_count', 0))
            
            # Ratios and derived features
            total_packets = flow_features.get('packet_count', 1)
            features.append(flow_features.get('syn_count', 0) / total_packets)  # SYN ratio
            features.append(flow_features.get('unique_dst_count', 0) / total_packets)  # Dst diversity
            
            # Convert to numpy array
            feature_vector = np.array(features, dtype=np.float64)
            
            # Handle any NaN or infinite values
            feature_vector = np.nan_to_num(feature_vector, nan=0.0, posinf=0.0, neginf=0.0)
            
            return feature_vector
            
        except Exception as e:
            logger.error(f"Error extracting features: {e}")
            return None
    
    def rule_based_detection(self, flow_features: Dict[str, Any]) -> tuple:
        """Simple rule-based detection as fallback when no ML model is available"""
        score = 0.0
        reasons = []
        
        packet_count = flow_features.get('packet_count', 0)
        packet_rate = flow_features.get('packet_rate', 0)
        unique_dst_count = flow_features.get('unique_dst_count', 0)
        syn_count = flow_features.get('syn_count', 0)
        protocol_counts = flow_features.get('protocol_counts', {})
        avg_packet_size = flow_features.get('avg_packet_size', 0)
        
        # High packet rate threshold
        if packet_rate > 100:
            score += 0.3
            reasons.append("High packet rate")
        
        # SYN flood detection
        if syn_count > 50 and syn_count / max(packet_count, 1) > 0.8:
            score += 0.4
            reasons.append("Potential SYN flood")
        
        # Low destination diversity (focusing on single target)
        if packet_count > 50 and unique_dst_count <= 2:
            score += 0.2
            reasons.append("Low destination diversity")
        
        # UDP flood detection
        udp_count = protocol_counts.get('UDP', 0)
        if udp_count > 100 and udp_count / max(packet_count, 1) > 0.9:
            score += 0.3
            reasons.append("Potential UDP flood")
        
        # ICMP flood detection
        icmp_count = protocol_counts.get('ICMP', 0)
        if icmp_count > 50:
            score += 0.25
            reasons.append("High ICMP traffic")
        
        # Very high volume
        if packet_count > 500:
            score += 0.2
            reasons.append("Very high packet volume")
        
        # Small packet size (could indicate attack)
        if avg_packet_size < 100 and packet_count > 100:
            score += 0.15
            reasons.append("Small average packet size")
        
        prediction = 1 if score > self.detection_threshold else 0
        
        return score, prediction, reasons
    
    def predict(self, flow_features: Dict[str, Any]) -> tuple:
        """Make DDoS prediction using ML model or rule-based fallback"""
        start_time = time.time()
        
        try:
            if self.model is not None:
                # Use ML model
                feature_vector = self.extract_feature_vector(flow_features)
                
                if feature_vector is None:
                    logger.error("Failed to extract feature vector")
                    return self.rule_based_detection(flow_features)
                
                # Reshape for single prediction
                features = feature_vector.reshape(1, -1)
                
                # Apply scaling if available
                if self.feature_scaler is not None:
                    features = self.feature_scaler.transform(features)
                
                # Get prediction and probability
                prediction = self.model.predict(features)[0]
                
                # Get prediction probability if available
                if hasattr(self.model, 'predict_proba'):
                    probabilities = self.model.predict_proba(features)[0]
                    score = probabilities[1] if len(probabilities) > 1 else probabilities[0]
                elif hasattr(self.model, 'decision_function'):
                    # For SVM-like models
                    decision_score = self.model.decision_function(features)[0]
                    score = 1.0 / (1.0 + np.exp(-decision_score))  # Sigmoid transformation
                else:
                    # Fallback to binary prediction
                    score = float(prediction)
                
                reasons = ["ML model prediction"]
                
            else:
                # Use rule-based detection
                score, prediction, reasons = self.rule_based_detection(flow_features)
            
            # Track prediction time
            prediction_time = time.time() - start_time
            self.prediction_times.append(prediction_time)
            self.predictions_count += 1
            
            # Log performance every 100 predictions
            if self.predictions_count % 100 == 0:
                avg_time = np.mean(self.prediction_times[-100:])
                logger.info(f"Average prediction time (last 100): {avg_time*1000:.2f}ms")
            
            return score, int(prediction), reasons
            
        except Exception as e:
            logger.error(f"Error in prediction: {e}")
            # Fallback to rule-based detection
            return self.rule_based_detection(flow_features)
    
    def determine_risk_level(self, score: float, prediction: int) -> str:
        """Determine risk level based on detection score"""
        if prediction == 0:
            return "low"
        elif score < 0.5:
            return "low"
        elif score < 0.7:
            return "medium"
        elif score < 0.9:
            return "high"
        else:
            return "critical"
    
    def calculate_confidence(self, score: float, prediction: int) -> float:
        """Calculate confidence in the prediction"""
        if prediction == 1:
            # For DDoS prediction, confidence increases with score
            return min(score * 1.2, 1.0)
        else:
            # For normal prediction, confidence is inverse of score
            return min((1.0 - score) * 1.2, 1.0)
    
    def process_flow_features(self, features: Dict[str, Any]):
        """Process flow features and generate alerts if needed"""
        try:
            src_ip = features.get('src_ip', '')
            if not src_ip:
                return
            
            # Make prediction
            score, prediction, reasons = self.predict(features)
            
            # Calculate confidence and risk level
            confidence = self.calculate_confidence(score, prediction)
            risk_level = self.determine_risk_level(score, prediction)
            
            # Create alert if DDoS is detected
            if prediction == 1:
                alert = DDoSAlert(
                    src_ip=src_ip,
                    detection_score=score,
                    prediction=prediction,
                    window_start=features.get('window_start', ''),
                    window_end=features.get('window_end', ''),
                    features=features,
                    timestamp=datetime.now().isoformat(),
                    confidence=confidence,
                    risk_level=risk_level
                )
                
                # Send alert
                alert_dict = asdict(alert)
                alert_dict['reasons'] = reasons
                
                self.producer.send(self.alert_topic, alert_dict)
                
                logger.warning(f"DDoS ALERT: {src_ip} - Score: {score:.3f}, Risk: {risk_level}")
                logger.warning(f"Reasons: {', '.join(reasons)}")
            else:
                logger.debug(f"Normal traffic: {src_ip} - Score: {score:.3f}")
        
        except Exception as e:
            logger.error(f"Error processing flow features: {e}")
    
    def start(self):
        """Start the ML consumer"""
        def signal_handler(signum, frame):
            logger.info("Received shutdown signal...")
            self.running = False
            self.consumer.close()
            self.producer.flush()
            self.producer.close()
            sys.exit(0)
        
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
        
        logger.info("Starting ML inference...")
        
        try:
            for message in self.consumer:
                if not self.running:
                    break
                
                features = message.value
                self.process_flow_features(features)
                
        except KeyboardInterrupt:
            logger.info("Keyboard interrupt received")
        except Exception as e:
            logger.error(f"Error in main processing loop: {e}")
        finally:
            self.running = False
            self.consumer.close()
            self.producer.flush()
            self.producer.close()

def main():
    bootstrap_servers = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    model_path = os.getenv("MODEL_PATH", "models/ddos_model.joblib")
    detection_threshold = float(os.getenv("DETECTION_THRESHOLD", "0.7"))
    
    consumer = MLConsumer(
        bootstrap_servers=bootstrap_servers,
        model_path=model_path,
        detection_threshold=detection_threshold
    )
    
    consumer.start()

if __name__ == "__main__":
    main()