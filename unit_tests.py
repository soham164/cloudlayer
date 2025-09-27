#!/usr/bin/env python3
"""
Unit Tests for DDoS Detection Pipeline Components
"""

import unittest
import json
import tempfile
import os
from datetime import datetime, timedelta
from unittest.mock import Mock, patch, MagicMock
import numpy as np
import pandas as pd

# Import components to test
import sys
sys.path.append('.')

# Mock Kafka imports for testing
sys.modules['kafka'] = Mock()
sys.modules['kafka.KafkaProducer'] = Mock()
sys.modules['kafka.KafkaConsumer'] = Mock()
sys.modules['scapy'] = Mock()
sys.modules['scapy.all'] = Mock()

class TestPacketProducer(unittest.TestCase):
    """Test cases for PacketProducer"""
    
    def setUp(self):
        """Set up test fixtures"""
        from packet_producer import PacketProducer
        self.producer = PacketProducer(simulation_mode=True)
    
    def test_message_schema_creation(self):
        """Test message schema creation"""
        packet_data = {
            "src_ip": "192.168.1.10",
            "dst_ip": "10.0.0.1",
            "src_port": 32768,
            "dst_port": 80,
            "protocol": "TCP",
            "packet_size": 1024
        }
        
        message = self.producer.create_message_schema(packet_data)
        
        self.assertIn("timestamp", message)
        self.assertEqual(message["src_ip"], "192.168.1.10")
        self.assertEqual(message["dst_ip"], "10.0.0.1")
        self.assertEqual(message["protocol"], "TCP")
        self.assertIsInstance(message["packet_size"], int)
    
    def test_normal_traffic_generation(self):
        """Test normal traffic generation"""
        traffic = self.producer.generate_normal_traffic()
        
        self.assertIn("src_ip", traffic)
        self.assertIn("dst_ip", traffic)
        self.assertIn("protocol", traffic)
        self.assertIn("packet_size", traffic)
        self.assertIn("flow_id", traffic)
        
        # Normal traffic should have reasonable packet sizes
        self.assertGreater(traffic["packet_size"], 0)
        self.assertLess(traffic["packet_size"], 2000)
    
    def test_ddos_traffic_generation(self):
        """Test DDoS traffic generation"""
        attack_traffic = self.producer.generate_ddos_traffic()
        
        self.assertIn("src_ip", attack_traffic)
        self.assertIn("dst_ip", attack_traffic)
        self.assertIn("protocol", attack_traffic)
        self.assertIn("packet_size", attack_traffic)
        
        # DDoS traffic should often target specific IPs
        self.assertTrue(len(attack_traffic["src_ip"]) > 0)
        self.assertTrue(len(attack_traffic["dst_ip"]) > 0)

class TestStreamProcessor(unittest.TestCase):
    """Test cases for StreamProcessor"""
    
    def setUp(self):
        """Set up test fixtures"""
        from stream_processor import StreamProcessor, FlowFeatures
        self.processor = StreamProcessor()
        self.FlowFeatures = FlowFeatures
    
    def test_entropy_calculation(self):
        """Test Shannon entropy calculation"""
        # Perfect distribution should have high entropy
        values = [1, 2, 3, 4, 5, 6, 7, 8] * 10
        entropy = self.processor.calculate_entropy(values)
        self.assertGreater(entropy, 2.5)  # log2(8) = 3, so should be close
        
        # Single value should have zero entropy
        single_value = [1] * 100
        entropy_single = self.processor.calculate_entropy(single_value)
        self.assertEqual(entropy_single, 0.0)
        
        # Empty list should return 0
        entropy_empty = self.processor.calculate_entropy([])
        self.assertEqual(entropy_empty, 0.0)
    
    def test_feature_extraction(self):
        """Test flow feature extraction"""
        # Create sample packets
        packets = []
        base_time = datetime.now()
        
        for i in range(10):
            packet = {
                "timestamp": (base_time + timedelta(seconds=i)).isoformat(),
                "src_ip": "192.168.1.100",
                "dst_ip": f"10.0.0.{i % 3 + 1}",  # 3 unique destinations
                "src_port": 32768 + i,
                "dst_port": 80,
                "protocol": "TCP",
                "packet_size": 64 + i * 10,
                "flags": "S" if i < 5 else "A",
                "ttl": 64
            }
            packets.append(packet)
        
        features = self.processor.extract_features("192.168.1.100", base_time, packets)
        
        self.assertIsInstance(features, self.FlowFeatures)
        self.assertEqual(features.src_ip, "192.168.1.100")
        self.assertEqual(features.packet_count, 10)
        self.assertEqual(features.unique_dst_count, 3)
        self.assertGreater(features.avg_packet_size, 0)
        self.assertGreater(features.packet_rate, 0)
        self.assertEqual(features.syn_count, 5)  # First 5 packets have SYN flag
    
    def test_window_start_calculation(self):
        """Test window start time calculation"""
        test_time = datetime(2024, 1, 1, 12, 0, 5)  # 5 seconds past the hour
        window_start = self.processor.get_window_start(test_time)
        
        # With 1-second slide interval, should align to the second
        self.assertEqual(window_start.second, 5)
        self.assertEqual(window_start.microsecond, 0)

class TestMLConsumer(unittest.TestCase):
    """Test cases for ML Consumer"""
    
    def setUp(self):
        """Set up test fixtures"""
        from ml_consumer import MLConsumer
        self.consumer = MLConsumer()
    
    def test_feature_vector_extraction(self):
        """Test feature vector extraction"""
        flow_features = {
            "packet_count": 100,
            "byte_count": 64000,
            "avg_packet_size": 640,
            "unique_dst_count": 2,
            "unique_dst_ports": 2,
            "packet_rate": 10.0,
            "byte_rate": 6400.0,
            "avg_ttl": 64,
            "min_packet_size": 60,
            "max_packet_size": 1200,
            "std_packet_size": 100,
            "port_entropy": 1.0,
            "protocol_diversity": 0.5,
            "protocol_counts": {"TCP": 80, "UDP": 18, "ICMP": 2},
            "syn_count": 10,
            "ack_count": 70,
            "rst_count": 0,
            "fin_count": 0
        }
        
        feature_vector = self.consumer.extract_feature_vector(flow_features)
        
        self.assertIsInstance(feature_vector, np.ndarray)
        self.assertEqual(len(feature_vector), 22)  # Expected number of features
        self.assertEqual(feature_vector[0], 100)  # packet_count
        self.assertEqual(feature_vector[1], 64000)  # byte_count
        
        # Check for NaN/inf handling
        self.assertTrue(np.all(np.isfinite(feature_vector)))
    
    def test_rule_based_detection(self):
        """Test rule-based detection fallback"""
        # Normal traffic
        normal_features = {
            "packet_count": 25,
            "packet_rate": 2.5,
            "unique_dst_count": 3,
            "syn_count": 2,
            "protocol_counts": {"TCP": 20, "UDP": 5},
            "avg_packet_size": 800
        }
        
        score, prediction, reasons = self.consumer.rule_based_detection(normal_features)
        self.assertEqual(prediction, 0)
        self.assertLess(score, 0.7)
        
        # DDoS-like traffic
        ddos_features = {
            "packet_count": 500,
            "packet_rate": 50.0,
            "unique_dst_count": 1,
            "syn_count": 480,
            "protocol_counts": {"TCP": 500},
            "avg_packet_size": 60
        }
        
        score, prediction, reasons = self.consumer.rule_based_detection(ddos_features)
        self.assertEqual(prediction, 1)
        self.assertGreater(score, 0.7)
        self.assertGreater(len(reasons), 0)
    
    def test_risk_level_determination(self):
        """Test risk level calculation"""
        # Low risk
        risk = self.consumer.determine_risk_level(0.3, 0)
        self.assertEqual(risk, "low")
        
        # Medium risk
        risk = self.consumer.determine_risk_level(0.6, 1)
        self.assertEqual(risk, "medium")
        
        # High risk
        risk = self.consumer.determine_risk_level(0.8, 1)
        self.assertEqual(risk, "high")
        
        # Critical risk
        risk = self.consumer.determine_risk_level(0.95, 1)
        self.assertEqual(risk, "critical")

class TestMitigationService(unittest.TestCase):
    """Test cases for Mitigation Service"""
    
    def setUp(self):
        """Set up test fixtures"""
        from mitigation_service import MitigationService
        self.service = MitigationService()
    
    def test_blocking_decision(self):
        """Test IP blocking decision logic"""
        # High score alert should trigger blocking
        high_score_alert = {
            "detection_score": 0.9,
            "risk_level": "critical",
            "confidence": 0.85
        }
        
        should_block = self.service.should_block_ip("192.168.1.100", high_score_alert)
        self.assertTrue(should_block)
        
        # Low score alert should not trigger blocking
        low_score_alert = {
            "detection_score": 0.3,
            "risk_level": "low",
            "confidence": 0.6
        }
        
        should_block = self.service.should_block_ip("192.168.1.101", low_score_alert)
        self.assertFalse(should_block)
    
    def test_ip_tracking(self):
        """Test IP alert tracking"""
        alert_data = {
            "detection_score": 0.6,
            "risk_level": "medium",
            "confidence": 0.7
        }
        
        # First alert
        self.service.should_block_ip("192.168.1.200", alert_data)
        self.assertEqual(self.service.ip_alert_counts["192.168.1.200"], 1)
        
        # Second alert - should increment counter
        self.service.should_block_ip("192.168.1.200", alert_data)
        self.assertEqual(self.service.ip_alert_counts["192.168.1.200"], 2)
        
        # Third alert - should trigger blocking due to multiple alerts
        should_block = self.service.should_block_ip("192.168.1.200", alert_data)
        self.assertTrue(should_block)
    
    @patch('mitigation_service.datetime')
    def test_auto_unblock_check(self, mock_datetime):
        """Test automatic unblocking of IPs"""
        # Mock current time
        current_time = datetime(2024, 1, 1, 12, 0, 0)
        mock_datetime.now.return_value = current_time
        
        # Add IP to blocked list (1 hour ago)
        block_time = current_time - timedelta(hours=1, minutes=1)  # Just over 1 hour
        self.service.blocked_ips["192.168.1.300"] = block_time
        
        # Mock the unblock_ip method to avoid Kafka operations
        self.service.unblock_ip = Mock()
        
        # Check auto-unblock
        self.service.check_auto_unblock()
        
        # Should call unblock_ip
        self.service.unblock_ip.assert_called_once_with("192.168.1.300", "Auto-unblock (time expired)")

class TestDashboardService(unittest.TestCase):
    """Test cases for Dashboard Service"""
    
    def setUp(self):
        """Set up test fixtures"""
        from dashboard import DashboardService
        self.dashboard = DashboardService()
    
    def test_alert_processing(self):
        """Test alert data processing"""
        alert_data = {
            "src_ip": "192.168.1.400",
            "risk_level": "high",
            "detection_score": 0.85,
            "timestamp": datetime.now().isoformat()
        }
        
        initial_alert_count = len(self.dashboard.recent_alerts)
        self.dashboard.process_alert(alert_data)
        
        self.assertEqual(len(self.dashboard.recent_alerts), initial_alert_count + 1)
        self.assertEqual(self.dashboard.alert_stats['total_alerts'], 1)
        self.assertEqual(self.dashboard.alert_stats['risk_high'], 1)
    
    def test_stats_calculation(self):
        """Test dashboard statistics calculation"""
        # Add some test alerts
        for i in range(5):
            alert = {
                "src_ip": f"192.168.1.{i + 10}",
                "risk_level": "medium",
                "processed_timestamp": datetime.now().isoformat()
            }
            self.dashboard.process_alert(alert)
        
        stats = self.dashboard.get_dashboard_stats()
        
        self.assertEqual(stats['total_alerts'], 5)
        self.assertIn('top_attacking_ips', stats)
        self.assertIn('risk_distribution', stats)
        self.assertIn('last_update', stats)

class TestPerformance(unittest.TestCase):
    """Performance-related tests"""
    
    def test_feature_extraction_performance(self):
        """Test that feature extraction meets performance requirements"""
        from stream_processor import StreamProcessor
        processor = StreamProcessor()
        
        # Create large packet set
        packets = []
        base_time = datetime.now()
        
        for i in range(1000):
            packet = {
                "timestamp": (base_time + timedelta(milliseconds=i * 10)).isoformat(),
                "src_ip": "192.168.1.100",
                "dst_ip": f"10.0.{i % 10}.{i % 20}",
                "src_port": 32768 + i,
                "dst_port": 80 + (i % 10),
                "protocol": "TCP",
                "packet_size": 64 + (i % 1400),
                "flags": "S" if i % 10 == 0 else "A",
                "ttl": 64
            }
            packets.append(packet)
        
        # Time the feature extraction
        start_time = datetime.now()
        features = processor.extract_features("192.168.1.100", base_time, packets)
        end_time = datetime.now()
        
        processing_time = (end_time - start_time).total_seconds()
        
        # Should process 1000 packets in reasonable time
        self.assertLess(processing_time, 1.0)  # Less than 1 second
        self.assertIsNotNone(features)
    
    def test_ml_inference_performance(self):
        """Test ML inference performance"""
        from ml_consumer import MLConsumer
        consumer = MLConsumer()
        
        # Create sample flow features
        flow_features = {
            "packet_count": 200,
            "byte_count": 128000,
            "avg_packet_size": 640,
            "unique_dst_count": 1,
            "unique_dst_ports": 1,
            "packet_rate": 20.0,
            "byte_rate": 12800.0,
            "avg_ttl": 48,
            "min_packet_size": 60,
            "max_packet_size": 1200,
            "std_packet_size": 50,
            "port_entropy": 0.5,
            "protocol_diversity": 0.1,
            "protocol_counts": {"TCP": 190, "UDP": 10},
            "syn_count": 180,
            "ack_count": 10,
            "rst_count": 0,
            "fin_count": 0
        }
        
        # Time multiple predictions
        start_time = datetime.now()
        for i in range(100):
            score, prediction, reasons = consumer.predict(flow_features)
        end_time = datetime.now()
        
        avg_time = (end_time - start_time).total_seconds() / 100
        
        # Should meet latency requirement (< 200ms = 0.2s)
        self.assertLess(avg_time, 0.2)

class TestDataValidation(unittest.TestCase):
    """Test data validation and edge cases"""
    
    def test_empty_packet_handling(self):
        """Test handling of empty packet data"""
        from stream_processor import StreamProcessor
        processor = StreamProcessor()
        
        # Empty packet list
        features = processor.extract_features("192.168.1.100", datetime.now(), [])
        self.assertIsNone(features)
    
    def test_malformed_packet_handling(self):
        """Test handling of malformed packets"""
        from stream_processor import StreamProcessor
        processor = StreamProcessor()
        
        # Packet with missing fields
        malformed_packet = {
            "src_ip": "192.168.1.100"
            # Missing other required fields
        }
        
        base_time = datetime.now()
        features = processor.extract_features("192.168.1.100", base_time, [malformed_packet])
        
        # Should still create features with defaults
        self.assertIsNotNone(features)
        self.assertEqual(features.packet_count, 1)
    
    def test_extreme_values(self):
        """Test handling of extreme values"""
        from ml_consumer import MLConsumer
        consumer = MLConsumer()
        
        # Features with extreme values
        extreme_features = {
            "packet_count": 1000000,  # Very high
            "byte_count": 0,  # Very low
            "avg_packet_size": float('inf'),  # Infinite
            "unique_dst_count": -1,  # Negative
            "packet_rate": float('nan'),  # NaN
            "protocol_counts": {}
        }
        
        # Should handle gracefully without crashing
        feature_vector = consumer.extract_feature_vector(extreme_features)
        self.assertIsNotNone(feature_vector)
        self.assertTrue(np.all(np.isfinite(feature_vector)))

class TestIntegration(unittest.TestCase):
    """Integration tests"""
    
    def test_message_flow_schema(self):
        """Test that message schemas are compatible between components"""
        from packet_producer import PacketProducer
        from stream_processor import StreamProcessor
        
        producer = PacketProducer(simulation_mode=True)
        processor = StreamProcessor()
        
        # Generate a packet
        packet_data = producer.generate_normal_traffic()
        message = producer.create_message_schema(packet_data)
        
        # Verify it can be processed by stream processor
        packets = [message]
        base_time = datetime.now()
        features = processor.extract_features(message['src_ip'], base_time, packets)
        
        self.assertIsNotNone(features)
        self.assertEqual(features.src_ip, message['src_ip'])
    
    def test_feature_to_ml_compatibility(self):
        """Test compatibility between stream processor output and ML input"""
        from stream_processor import StreamProcessor
        from ml_consumer import MLConsumer
        from dataclasses import asdict
        
        processor = StreamProcessor()
        consumer = MLConsumer()
        
        # Create sample packets
        packets = []
        for i in range(10):
            packet = {
                "timestamp": datetime.now().isoformat(),
                "src_ip": "192.168.1.100",
                "dst_ip": "10.0.0.1",
                "src_port": 32768 + i,
                "dst_port": 80,
                "protocol": "TCP",
                "packet_size": 64 + i * 10,
                "flags": "S",
                "ttl": 64
            }
            packets.append(packet)
        
        # Extract features
        features = processor.extract_features("192.168.1.100", datetime.now(), packets)
        feature_dict = asdict(features)
        
        # Test ML processing
        score, prediction, reasons = consumer.predict(feature_dict)
        
        self.assertIsInstance(score, float)
        self.assertIn(prediction, [0, 1])
        self.assertIsInstance(reasons, list)

def run_tests():
    """Run all tests"""
    # Create test suite
    test_classes = [
        TestPacketProducer,
        TestStreamProcessor,
        TestMLConsumer,
        TestMitigationService,
        TestDashboardService,
        TestPerformance,
        TestDataValidation,
        TestIntegration
    ]
    
    loader = unittest.TestLoader()
    suites = []
    
    for test_class in test_classes:
        suite = loader.loadTestsFromTestCase(test_class)
        suites.append(suite)
    
    # Combine all test suites
    combined_suite = unittest.TestSuite(suites)
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(combined_suite)
    
    return result.wasSuccessful()

if __name__ == '__main__':
    # Run tests if script is executed directly
    success = run_tests()
    
    if success:
        print("\n" + "="*50)
        print("ALL TESTS PASSED! ✅")
        print("="*50)
    else:
        print("\n" + "="*50)
        print("SOME TESTS FAILED! ❌")
        print("="*50)
        exit(1)