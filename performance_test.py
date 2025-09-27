#!/usr/bin/env python3
"""
Performance Test Script
Tests throughput and latency of the DDoS detection pipeline
"""

import time
import json
import threading
import statistics
from datetime import datetime, timedelta
from typing import List, Dict, Any
from kafka import KafkaProducer, KafkaConsumer
from kafka.admin import KafkaAdminClient, NewTopic
import argparse
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class PerformanceTest:
    def __init__(self, bootstrap_servers: str = "localhost:9092"):
        self.bootstrap_servers = bootstrap_servers
        self.results = {
            'messages_sent': 0,
            'messages_received': 0,
            'send_times': [],
            'latencies': [],
            'errors': 0,
            'start_time': None,
            'end_time': None
        }
        
    def setup_topics(self):
        """Create required Kafka topics"""
        admin_client = KafkaAdminClient(bootstrap_servers=self.bootstrap_servers)
        
        topics = [
            NewTopic("network_traffic", num_partitions=3, replication_factor=1),
            NewTopic("flow_features", num_partitions=3, replication_factor=1),
            NewTopic("ddos_alerts", num_partitions=3, replication_factor=1),
            NewTopic("mitigation", num_partitions=3, replication_factor=1)
        ]
        
        try:
            admin_client.create_topics(topics, validate_only=False)
            logger.info("Topics created successfully")
        except Exception as e:
            logger.info(f"Topics may already exist: {e}")
        
        admin_client.close()
    
    def generate_test_packet(self, message_id: int) -> Dict[str, Any]:
        """Generate a test network packet"""
        timestamp = datetime.now()
        
        return {
            "message_id": message_id,
            "timestamp": timestamp.isoformat(),
            "src_ip": f"192.168.1.{10 + (message_id % 245)}",
            "dst_ip": "192.168.1.100",
            "src_port": 32768 + (message_id % 32767),
            "dst_port": 80,
            "protocol": "TCP",
            "packet_size": 64 + (message_id % 1400),
            "flags": "S",
            "flow_id": f"test_flow_{message_id}",
            "ttl": 64,
            "window_size": 8192,
            "payload_size": 24,
            "test_start_time": timestamp.timestamp()
        }
    
    def producer_thread(self, num_messages: int, messages_per_second: int):
        """Producer thread to send test messages"""
        producer = KafkaProducer(
            bootstrap_servers=self.bootstrap_servers,
            value_serializer=lambda x: json.dumps(x).encode('utf-8'),
            acks='all',
            retries=3,
            batch_size=16384,
            linger_ms=1
        )
        
        interval = 1.0 / messages_per_second
        self.results['start_time'] = time.time()
        
        try:
            for i in range(num_messages):
                start_time = time.time()
                
                packet = self.generate_test_packet(i)
                producer.send('network_traffic', packet)
                
                send_time = time.time() - start_time
                self.results['send_times'].append(send_time)
                self.results['messages_sent'] += 1
                
                if i % 100 == 0:
                    logger.info(f"Sent {i}/{num_messages} messages")
                
                # Rate limiting
                elapsed = time.time() - start_time
                sleep_time = max(0, interval - elapsed)
                time.sleep(sleep_time)
                
        except Exception as e:
            logger.error(f"Producer error: {e}")
            self.results['errors'] += 1
        finally:
            producer.flush()
            producer.close()
            self.results['end_time'] = time.time()
            logger.info(f"Producer finished: {self.results['messages_sent']} messages sent")
    
    def consumer_thread(self, topic: str, timeout_seconds: int = 60):
        """Consumer thread to receive and measure latency"""
        consumer = KafkaConsumer(
            topic,
            bootstrap_servers=self.bootstrap_servers,
            value_deserializer=lambda m: json.loads(m.decode('utf-8')),
            group_id=f'perf_test_{topic}',
            auto_offset_reset='latest',
            consumer_timeout_ms=timeout_seconds * 1000
        )
        
        start_time = time.time()
        
        try:
            for message in consumer:
                receive_time = time.time()
                data = message.value
                
                # Calculate latency if test message
                if 'test_start_time' in data:
                    latency = receive_time - data['test_start_time']
                    self.results['latencies'].append(latency)
                
                self.results['messages_received'] += 1
                
                if self.results['messages_received'] % 100 == 0:
                    logger.info(f"Received {self.results['messages_received']} messages from {topic}")
                
                # Check timeout
                if time.time() - start_time > timeout_seconds:
                    logger.info(f"Consumer timeout reached for {topic}")
                    break
                    
        except Exception as e:
            logger.error(f"Consumer error for {topic}: {e}")
        finally:
            consumer.close()
            logger.info(f"Consumer finished for {topic}: {self.results['messages_received']} messages received")
    
    def run_throughput_test(self, num_messages: int, messages_per_second: int):
        """Run throughput test"""
        logger.info(f"Starting throughput test: {num_messages} messages at {messages_per_second} msgs/sec")
        
        # Start consumer first
        consumer_thread = threading.Thread(
            target=self.consumer_thread,
            args=('ddos_alerts', 120),  # 2 minute timeout
            daemon=True
        )
        consumer_thread.start()
        
        # Wait a bit for consumer to be ready
        time.sleep(2)
        
        # Start producer
        producer_thread = threading.Thread(
            target=self.producer_thread,
            args=(num_messages, messages_per_second)
        )
        producer_thread.start()
        producer_thread.join()
        
        # Wait for consumer to finish
        consumer_thread.join(timeout=30)
        
        return self.calculate_results()
    
    def run_latency_test(self, num_samples: int = 100):
        """Run latency-focused test"""
        logger.info(f"Starting latency test with {num_samples} samples")
        
        # Start consumer
        consumer_thread = threading.Thread(
            target=self.consumer_thread,
            args=('flow_features', 60),
            daemon=True
        )
        consumer_thread.start()
        
        time.sleep(2)
        
        # Send messages one by one and measure latency
        producer = KafkaProducer(
            bootstrap_servers=self.bootstrap_servers,
            value_serializer=lambda x: json.dumps(x).encode('utf-8'),
            acks='all'
        )
        
        latencies = []
        
        for i in range(num_samples):
            start_time = time.time()
            packet = self.generate_test_packet(i)
            
            producer.send('network_traffic', packet).get(timeout=5)  # Synchronous send
            
            latency = time.time() - start_time
            latencies.append(latency)
            
            if i % 10 == 0:
                logger.info(f"Latency sample {i}/{num_samples}: {latency*1000:.2f}ms")
            
            time.sleep(0.1)  # Small delay between samples
        
        producer.close()
        consumer_thread.join(timeout=30)
        
        return {
            'avg_latency_ms': statistics.mean(latencies) * 1000,
            'median_latency_ms': statistics.median(latencies) * 1000,
            'p95_latency_ms': sorted(latencies)[int(0.95 * len(latencies))] * 1000,
            'p99_latency_ms': sorted(latencies)[int(0.99 * len(latencies))] * 1000,
            'min_latency_ms': min(latencies) * 1000,
            'max_latency_ms': max(latencies) * 1000,
            'samples': len(latencies)
        }
    
    def calculate_results(self) -> Dict[str, Any]:
        """Calculate performance test results"""
        duration = self.results['end_time'] - self.results['start_time']
        
        results = {
            'duration_seconds': duration,
            'messages_sent': self.results['messages_sent'],
            'messages_received': self.results['messages_received'],
            'throughput_msgs_per_sec': self.results['messages_sent'] / duration if duration > 0 else 0,
            'errors': self.results['errors'],
            'success_rate': (self.results['messages_sent'] - self.results['errors']) / self.results['messages_sent'] if self.results['messages_sent'] > 0 else 0
        }
        
        # Latency statistics
        if self.results['latencies']:
            latencies_ms = [l * 1000 for l in self.results['latencies']]
            results.update({
                'avg_latency_ms': statistics.mean(latencies_ms),
                'median_latency_ms': statistics.median(latencies_ms),
                'p95_latency_ms': sorted(latencies_ms)[int(0.95 * len(latencies_ms))] if len(latencies_ms) > 0 else 0,
                'p99_latency_ms': sorted(latencies_ms)[int(0.99 * len(latencies_ms))] if len(latencies_ms) > 0 else 0,
                'min_latency_ms': min(latencies_ms),
                'max_latency_ms': max(latencies_ms)
            })
        
        # Send time statistics
        if self.results['send_times']:
            send_times_ms = [t * 1000 for t in self.results['send_times']]
            results.update({
                'avg_send_time_ms': statistics.mean(send_times_ms),
                'max_send_time_ms': max(send_times_ms)
            })
        
        return results
    
    def print_results(self, results: Dict[str, Any]):
        """Print formatted test results"""
        print("\n" + "="*60)
        print("PERFORMANCE TEST RESULTS")
        print("="*60)
        
        print(f"Duration: {results.get('duration_seconds', 0):.2f} seconds")
        print(f"Messages sent: {results.get('messages_sent', 0)}")
        print(f"Messages received: {results.get('messages_received', 0)}")
        print(f"Throughput: {results.get('throughput_msgs_per_sec', 0):.2f} msgs/sec")
        print(f"Success rate: {results.get('success_rate', 0)*100:.2f}%")
        print(f"Errors: {results.get('errors', 0)}")
        
        if 'avg_latency_ms' in results:
            print(f"\nLatency Statistics:")
            print(f"  Average: {results.get('avg_latency_ms', 0):.2f} ms")
            print(f"  Median: {results.get('median_latency_ms', 0):.2f} ms")
            print(f"  95th percentile: {results.get('p95_latency_ms', 0):.2f} ms")
            print(f"  99th percentile: {results.get('p99_latency_ms', 0):.2f} ms")
            print(f"  Min: {results.get('min_latency_ms', 0):.2f} ms")
            print(f"  Max: {results.get('max_latency_ms', 0):.2f} ms")
        
        if 'avg_send_time_ms' in results:
            print(f"\nSend Time Statistics:")
            print(f"  Average send time: {results.get('avg_send_time_ms', 0):.2f} ms")
            print(f"  Max send time: {results.get('max_send_time_ms', 0):.2f} ms")
        
        print("="*60)
        
        # Performance assessment
        avg_latency = results.get('avg_latency_ms', 0)
        throughput = results.get('throughput_msgs_per_sec', 0)
        
        print("\nPERFORMANCE ASSESSMENT:")
        
        if avg_latency < 200:
            print("✅ Latency requirement met (< 200ms)")
        else:
            print("❌ Latency requirement NOT met (>= 200ms)")
        
        if throughput >= 1000:
            print("✅ Throughput requirement met (>= 1000 msgs/sec)")
        else:
            print("❌ Throughput requirement NOT met (< 1000 msgs/sec)")
        
        success_rate = results.get('success_rate', 0)
        if success_rate > 0.99:
            print("✅ High reliability (> 99% success rate)")
        elif success_rate > 0.95:
            print("⚠️  Good reliability (> 95% success rate)")
        else:
            print("❌ Low reliability (<= 95% success rate)")

def main():
    parser = argparse.ArgumentParser(description='DDoS Pipeline Performance Test')
    parser.add_argument('--bootstrap-servers', default='localhost:9092', 
                       help='Kafka bootstrap servers')
    parser.add_argument('--test-type', choices=['throughput', 'latency', 'both'], 
                       default='both', help='Type of test to run')
    parser.add_argument('--num-messages', type=int, default=1000, 
                       help='Number of messages for throughput test')
    parser.add_argument('--messages-per-second', type=int, default=100, 
                       help='Messages per second for throughput test')
    parser.add_argument('--latency-samples', type=int, default=100, 
                       help='Number of samples for latency test')
    
    args = parser.parse_args()
    
    test = PerformanceTest(args.bootstrap_servers)
    
    # Setup Kafka topics
    test.setup_topics()
    time.sleep(5)  # Wait for topics to be ready
    
    if args.test_type in ['throughput', 'both']:
        print(f"Running throughput test...")
        throughput_results = test.run_throughput_test(
            args.num_messages, 
            args.messages_per_second
        )
        test.print_results(throughput_results)
    
    if args.test_type in ['latency', 'both']:
        print(f"\nRunning latency test...")
        # Reset results for latency test
        test.results = {
            'messages_sent': 0,
            'messages_received': 0,
            'send_times': [],
            'latencies': [],
            'errors': 0,
            'start_time': None,
            'end_time': None
        }
        
        latency_results = test.run_latency_test(args.latency_samples)
        test.print_results(latency_results)

if __name__ == "__main__":
    main()