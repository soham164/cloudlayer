#!/usr/bin/env python3
"""
Packet Producer Service
Generates network traffic data and publishes to Kafka topic "network_traffic"
"""

import json
import time
import random
import logging
import os
from datetime import datetime
from typing import Dict, Any
from kafka import KafkaProducer
import numpy as np
import threading
import signal
import sys

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class PacketProducer:
    def __init__(self, bootstrap_servers: str = "localhost:9092", 
                 topic: str = "network_traffic", 
                 message_rate: int = 100,
                 simulation_mode: bool = True):
        self.bootstrap_servers = bootstrap_servers
        self.topic = topic
        self.message_rate = message_rate
        self.simulation_mode = simulation_mode
        self.running = True
        
        # Initialize Kafka producer
        self.producer = KafkaProducer(
            bootstrap_servers=bootstrap_servers,
            value_serializer=lambda x: json.dumps(x).encode('utf-8'),
            acks='all',
            retries=3,
            batch_size=16384,
            linger_ms=10,
            buffer_memory=33554432
        )
        
        # Protocol mappings
        self.protocol_map = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
        
        logger.info(f"PacketProducer initialized - Mode: {'Simulation' if simulation_mode else 'Live Capture'}")
    
    def create_message_schema(self, packet_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create standardized message schema for Kafka"""
        return {
            "timestamp": packet_data.get("timestamp", datetime.now().isoformat()),
            "src_ip": packet_data.get("src_ip", ""),
            "dst_ip": packet_data.get("dst_ip", ""),
            "src_port": packet_data.get("src_port", 0),
            "dst_port": packet_data.get("dst_port", 0),
            "protocol": packet_data.get("protocol", ""),
            "packet_size": packet_data.get("packet_size", 0),
            "flags": packet_data.get("flags", ""),
            "flow_id": packet_data.get("flow_id", ""),
            "ttl": packet_data.get("ttl", 64),
            "window_size": packet_data.get("window_size", 0),
            "payload_size": packet_data.get("payload_size", 0)
        }
    
    def generate_normal_traffic(self) -> Dict[str, Any]:
        """Generate simulated normal network traffic"""
        src_ips = [
            "192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.15",
            "10.0.0.5", "10.0.0.6", "172.16.0.10", "172.16.0.11"
        ]
        dst_ips = [
            "8.8.8.8", "1.1.1.1", "192.168.1.1", "10.0.0.1",
            "172.217.12.142", "151.101.1.140", "104.16.123.96"
        ]
        
        protocols = ["TCP", "UDP", "ICMP"]
        protocol_weights = [0.7, 0.25, 0.05]
        
        protocol = np.random.choice(protocols, p=protocol_weights)
        src_ip = random.choice(src_ips)
        dst_ip = random.choice(dst_ips)
        
        if protocol == "TCP":
            src_port = random.randint(32768, 65535)
            dst_port = random.choices([80, 443, 22, 25, 53, 21, 23], 
                                    weights=[30, 25, 10, 5, 15, 5, 10])[0]
            packet_size = random.randint(40, 1500)
            flags = random.choice(["S", "SA", "A", "FA", "R", "P"])
            window_size = random.randint(1024, 65535)
        elif protocol == "UDP":
            src_port = random.randint(32768, 65535)
            dst_port = random.choices([53, 67, 68, 123, 161], 
                                    weights=[40, 20, 20, 15, 5])[0]
            packet_size = random.randint(20, 1024)
            flags = ""
            window_size = 0
        else:  # ICMP
            src_port = 0
            dst_port = 0
            packet_size = random.randint(28, 84)
            flags = ""
            window_size = 0
        
        flow_id = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
        
        return {
            "timestamp": datetime.now().isoformat(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "packet_size": packet_size,
            "flags": flags,
            "flow_id": flow_id,
            "ttl": random.randint(56, 128),
            "window_size": window_size,
            "payload_size": packet_size - 40 if packet_size > 40 else 0
        }
    
    def generate_ddos_traffic(self) -> Dict[str, Any]:
        """Generate simulated DDoS attack traffic"""
        # Simulate various DDoS attack patterns
        attack_types = ["syn_flood", "udp_flood", "icmp_flood", "volumetric"]
        attack_type = random.choice(attack_types)
        
        if attack_type == "syn_flood":
            # SYN flood - many connections from different IPs to same target
            src_ip = f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}"
            dst_ip = "192.168.1.100"  # Target server
            src_port = random.randint(1024, 65535)
            dst_port = 80
            protocol = "TCP"
            flags = "S"
            packet_size = 60
            window_size = random.randint(1024, 8192)
            
        elif attack_type == "udp_flood":
            # UDP flood - high volume UDP packets
            src_ip = f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 255)}"
            dst_ip = "192.168.1.100"
            src_port = random.randint(1024, 65535)
            dst_port = random.choice([53, 123, 161, 1900])
            protocol = "UDP"
            flags = ""
            packet_size = random.randint(64, 1024)
            window_size = 0
            
        elif attack_type == "icmp_flood":
            # ICMP flood - ping flood
            src_ip = f"172.16.{random.randint(0, 255)}.{random.randint(1, 255)}"
            dst_ip = "192.168.1.100"
            src_port = 0
            dst_port = 0
            protocol = "ICMP"
            flags = ""
            packet_size = random.randint(64, 1024)
            window_size = 0
            
        else:  # volumetric
            # High volume mixed traffic
            protocols = ["TCP", "UDP"]
            protocol = random.choice(protocols)
            src_ip = f"203.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 255)}"
            dst_ip = "192.168.1.100"
            
            if protocol == "TCP":
                src_port = random.randint(1024, 65535)
                dst_port = random.choice([80, 443, 8080])
                flags = random.choice(["S", "A", "P"])
                packet_size = random.randint(1000, 1500)
                window_size = random.randint(1024, 16384)
            else:
                src_port = random.randint(1024, 65535)
                dst_port = random.choice([53, 67, 123])
                flags = ""
                packet_size = random.randint(512, 1400)
                window_size = 0
        
        flow_id = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
        
        return {
            "timestamp": datetime.now().isoformat(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "packet_size": packet_size,
            "flags": flags,
            "flow_id": flow_id,
            "ttl": random.randint(32, 64),  # Lower TTL for attacks
            "window_size": window_size,
            "payload_size": packet_size - 40 if packet_size > 40 else 0
        }
    
    def packet_callback(self, packet):
        """Callback for live packet capture (requires scapy)"""
        try:
            # This is a placeholder for live packet capture
            # In a real implementation, you would use scapy here
            # For now, we'll just generate synthetic data
            logger.warning("Live packet capture not implemented, falling back to simulation")
            return self.generate_normal_traffic()
                
        except Exception as e:
            logger.error(f"Error processing packet: {e}")
            return None
    
    def send_message(self, message: Dict[str, Any]):
        """Send message to Kafka topic"""
        try:
            future = self.producer.send(self.topic, message)
            # Non-blocking send for better performance
            
        except Exception as e:
            logger.error(f"Error sending message: {e}")
    
    def run_simulation(self):
        """Run traffic simulation mode"""
        logger.info("Starting traffic simulation...")
        interval = 1.0 / self.message_rate
        
        message_count = 0
        start_time = time.time()
        
        while self.running:
            try:
                # Generate mix of normal and attack traffic
                # 80% normal, 20% attack for demonstration
                if random.random() < 0.8:
                    packet_data = self.generate_normal_traffic()
                else:
                    packet_data = self.generate_ddos_traffic()
                
                message = self.create_message_schema(packet_data)
                self.send_message(message)
                
                message_count += 1
                
                # Log statistics every 100 messages
                if message_count % 100 == 0:
                    elapsed = time.time() - start_time
                    rate = message_count / elapsed if elapsed > 0 else 0
                    logger.info(f"Sent {message_count} messages, rate: {rate:.2f} msgs/sec")
                
                time.sleep(interval)
                
            except KeyboardInterrupt:
                break
            except Exception as e:
                logger.error(f"Error in simulation: {e}")
                time.sleep(1)
        
        logger.info(f"Simulation stopped. Total messages sent: {message_count}")
    
    def run_live_capture(self):
        """Run live packet capture mode (placeholder)"""
        logger.info("Starting live packet capture...")
        logger.warning("Live packet capture requires root privileges and is not fully implemented")
        logger.info("Falling back to simulation mode...")
        
        # For now, fall back to simulation
        self.simulation_mode = True
        self.run_simulation()
    
    def start(self):
        """Start the packet producer"""
        def signal_handler(signum, frame):
            logger.info("Received shutdown signal...")
            self.running = False
            self.producer.flush()
            self.producer.close()
            sys.exit(0)
        
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
        
        # Wait for Kafka to be ready
        logger.info("Waiting for Kafka to be ready...")
        retry_count = 0
        max_retries = 30
        
        while retry_count < max_retries:
            try:
                # Test Kafka connection
                metadata = self.producer.bootstrap_connected()
                if metadata or retry_count > 10:  # Give it some time even if bootstrap check fails
                    break
                logger.info(f"Kafka not ready, retrying... ({retry_count + 1}/{max_retries})")
                time.sleep(2)
                retry_count += 1
            except Exception as e:
                logger.warning(f"Kafka connection test failed: {e}")
                time.sleep(2)
                retry_count += 1
        
        if retry_count >= max_retries:
            logger.error("Could not connect to Kafka after maximum retries")
            sys.exit(1)
        
        logger.info("Kafka connection established")
        
        if self.simulation_mode:
            self.run_simulation()
        else:
            self.run_live_capture()

def main():
    bootstrap_servers = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    message_rate = int(os.getenv("MESSAGE_RATE", "100"))
    simulation_mode = os.getenv("SIMULATION_MODE", "true").lower() == "true"
    
    logger.info(f"Starting Packet Producer with config:")
    logger.info(f"  Kafka servers: {bootstrap_servers}")
    logger.info(f"  Message rate: {message_rate} msgs/sec")
    logger.info(f"  Simulation mode: {simulation_mode}")
    
    producer = PacketProducer(
        bootstrap_servers=bootstrap_servers,
        message_rate=message_rate,
        simulation_mode=simulation_mode
    )
    
    producer.start()

if __name__ == "__main__":
    main()