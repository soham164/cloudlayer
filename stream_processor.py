#!/usr/bin/env python3
"""
Stream Processor Service
Consumes network traffic data and produces aggregated features for ML inference
"""

import json
import time
import logging
import os
from datetime import datetime, timedelta
from typing import Dict, Any, List
from collections import defaultdict, deque
from kafka import KafkaConsumer, KafkaProducer
import numpy as np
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
class FlowFeatures:
    """Data class for flow features"""
    src_ip: str
    window_start: str
    window_end: str
    packet_count: int
    byte_count: int
    avg_packet_size: float
    protocol_counts: Dict[str, int]
    unique_dst_count: int
    unique_dst_ports: int
    packet_rate: float
    byte_rate: float
    tcp_flag_counts: Dict[str, int]
    avg_ttl: float
    min_packet_size: int
    max_packet_size: int
    std_packet_size: float
    port_entropy: float
    protocol_diversity: float
    syn_count: int
    ack_count: int
    rst_count: int
    fin_count: int

class StreamProcessor:
    def __init__(self, 
                 bootstrap_servers: str = "localhost:9092",
                 input_topic: str = "network_traffic",
                 output_topic: str = "flow_features",
                 window_size: int = 10,
                 slide_interval: int = 1):
        
        self.bootstrap_servers = bootstrap_servers
        self.input_topic = input_topic
        self.output_topic = output_topic
        self.window_size = window_size  # seconds
        self.slide_interval = slide_interval  # seconds
        self.running = True
        
        # Data structures for windowing
        self.windows = defaultdict(lambda: defaultdict(list))  # {src_ip: {window_start: [packets]}}
        self.window_lock = threading.Lock()
        
        # Initialize Kafka consumer
        self.consumer = KafkaConsumer(
            input_topic,
            bootstrap_servers=bootstrap_servers,
            value_deserializer=lambda m: json.loads(m.decode('utf-8')),
            group_id='stream_processor',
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
            linger_ms=10
        )
        
        logger.info(f"StreamProcessor initialized - Window: {window_size}s, Slide: {slide_interval}s")
    
    def get_window_start(self, timestamp: datetime) -> datetime:
        """Get the window start time for a given timestamp"""
        epoch = datetime(1970, 1, 1)
        seconds_since_epoch = (timestamp - epoch).total_seconds()
        window_number = int(seconds_since_epoch // self.slide_interval)
        return epoch + timedelta(seconds=window_number * self.slide_interval)
    
    def calculate_entropy(self, values: List[int]) -> float:
        """Calculate Shannon entropy of a list of values"""
        if not values:
            return 0.0
        
        # Count frequencies
        freq = defaultdict(int)
        for value in values:
            freq[value] += 1
        
        # Calculate probabilities
        total = len(values)
        probabilities = [count / total for count in freq.values()]
        
        # Calculate entropy
        entropy = 0.0
        for p in probabilities:
            if p > 0:
                entropy -= p * np.log2(p)
        
        return entropy
    
    def extract_features(self, src_ip: str, window_start: datetime, packets: List[Dict]) -> FlowFeatures:
        """Extract features from a window of packets for a source IP"""
        if not packets:
            return None
        
        window_end = window_start + timedelta(seconds=self.window_size)
        
        # Basic counts
        packet_count = len(packets)
        byte_count = sum(p.get('packet_size', 0) for p in packets)
        packet_sizes = [p.get('packet_size', 0) for p in packets]
        
        # Average packet size
        avg_packet_size = byte_count / packet_count if packet_count > 0 else 0
        
        # Protocol counts
        protocol_counts = defaultdict(int)
        for p in packets:
            protocol_counts[p.get('protocol', 'unknown')] += 1
        
        # Unique destinations
        unique_dsts = set(p.get('dst_ip', '') for p in packets)
        unique_dst_count = len(unique_dsts)
        
        # Unique destination ports
        unique_dst_ports_set = set()
        src_ports = []
        for p in packets:
            if p.get('dst_port', 0) > 0:
                unique_dst_ports_set.add(p.get('dst_port', 0))
            if p.get('src_port', 0) > 0:
                src_ports.append(p.get('src_port', 0))
        
        unique_dst_ports = len(unique_dst_ports_set)
        
        # Rates (per second)
        window_duration = self.window_size
        packet_rate = packet_count / window_duration
        byte_rate = byte_count / window_duration
        
        # TCP flag analysis
        tcp_flag_counts = defaultdict(int)
        syn_count = ack_count = rst_count = fin_count = 0
        
        for p in packets:
            flags = p.get('flags', '')
            if flags:
                tcp_flag_counts[flags] += 1
                if 'S' in flags and 'A' not in flags:  # SYN
                    syn_count += 1
                if 'A' in flags:  # ACK
                    ack_count += 1
                if 'R' in flags:  # RST
                    rst_count += 1
                if 'F' in flags:  # FIN
                    fin_count += 1
        
        # TTL statistics
        ttls = [p.get('ttl', 64) for p in packets if p.get('ttl', 0) > 0]
        avg_ttl = np.mean(ttls) if ttls else 64
        
        # Packet size statistics
        min_packet_size = min(packet_sizes) if packet_sizes else 0
        max_packet_size = max(packet_sizes) if packet_sizes else 0
        std_packet_size = np.std(packet_sizes) if len(packet_sizes) > 1 else 0
        
        # Port entropy
        port_entropy = self.calculate_entropy(src_ports) if src_ports else 0
        
        # Protocol diversity (normalized entropy)
        protocol_diversity = 0
        if len(protocol_counts) > 1:
            protocol_values = list(protocol_counts.values())
            protocol_entropy = self.calculate_entropy(protocol_values)
            max_entropy = np.log2(len(protocol_counts))
            protocol_diversity = protocol_entropy / max_entropy if max_entropy > 0 else 0
        
        return FlowFeatures(
            src_ip=src_ip,
            window_start=window_start.isoformat(),
            window_end=window_end.isoformat(),
            packet_count=packet_count,
            byte_count=byte_count,
            avg_packet_size=avg_packet_size,
            protocol_counts=dict(protocol_counts),
            unique_dst_count=unique_dst_count,
            unique_dst_ports=unique_dst_ports,
            packet_rate=packet_rate,
            byte_rate=byte_rate,
            tcp_flag_counts=dict(tcp_flag_counts),
            avg_ttl=avg_ttl,
            min_packet_size=min_packet_size,
            max_packet_size=max_packet_size,
            std_packet_size=std_packet_size,
            port_entropy=port_entropy,
            protocol_diversity=protocol_diversity,
            syn_count=syn_count,
            ack_count=ack_count,
            rst_count=rst_count,
            fin_count=fin_count
        )
    
    def cleanup_old_windows(self):
        """Remove old windows to prevent memory leaks"""
        current_time = datetime.now()
        cutoff_time = current_time - timedelta(seconds=self.window_size * 2)
        
        with self.window_lock:
            for src_ip in list(self.windows.keys()):
                for window_start in list(self.windows[src_ip].keys()):
                    if datetime.fromisoformat(window_start.replace('Z', '+00:00').replace('+00:00', '')) < cutoff_time:
                        del self.windows[src_ip][window_start]
                
                # Remove empty src_ip entries
                if not self.windows[src_ip]:
                    del self.windows[src_ip]
    
    def process_packet(self, packet: Dict[str, Any]):
        """Process a single packet and update windows"""
        try:
            timestamp_str = packet.get('timestamp', datetime.now().isoformat())
            timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00').replace('+00:00', ''))
            src_ip = packet.get('src_ip', '')
            
            if not src_ip:
                return
            
            # Get window start time
            window_start = self.get_window_start(timestamp)
            window_key = window_start.isoformat()
            
            # Add packet to appropriate window
            with self.window_lock:
                self.windows[src_ip][window_key].append(packet)
            
            # Check if we should process this window
            current_time = datetime.now()
            window_end = window_start + timedelta(seconds=self.window_size)
            
            # Process window if it's complete (past window end + small buffer)
            if current_time > window_end + timedelta(seconds=1):
                self.process_window(src_ip, window_start)
        
        except Exception as e:
            logger.error(f"Error processing packet: {e}")
    
    def process_window(self, src_ip: str, window_start: datetime):
        """Process a complete window and extract features"""
        window_key = window_start.isoformat()
        
        with self.window_lock:
            if src_ip not in self.windows or window_key not in self.windows[src_ip]:
                return
            
            packets = self.windows[src_ip][window_key].copy()
            # Don't delete immediately in case of late arrivals
        
        if not packets:
            return
        
        try:
            # Extract features
            features = self.extract_features(src_ip, window_start, packets)
            
            if features:
                # Convert to dictionary for JSON serialization
                feature_dict = asdict(features)
                
                # Send to output topic
                self.producer.send(self.output_topic, feature_dict)
                
                logger.debug(f"Processed window for {src_ip}: {features.packet_count} packets")
        
        except Exception as e:
            logger.error(f"Error processing window for {src_ip}: {e}")
    
    def window_processor_thread(self):
        """Background thread to process windows periodically"""
        while self.running:
            try:
                current_time = datetime.now()
                
                # Process all windows that should be complete
                with self.window_lock:
                    windows_to_process = []
                    for src_ip, src_windows in self.windows.items():
                        for window_key in list(src_windows.keys()):
                            window_start = datetime.fromisoformat(window_key)
                            window_end = window_start + timedelta(seconds=self.window_size)
                            
                            # Process if window is complete
                            if current_time > window_end + timedelta(seconds=0.5):
                                windows_to_process.append((src_ip, window_start))
                
                # Process windows outside of lock
                for src_ip, window_start in windows_to_process:
                    self.process_window(src_ip, window_start)
                
                # Cleanup old windows
                self.cleanup_old_windows()
                
                time.sleep(self.slide_interval)
                
            except Exception as e:
                logger.error(f"Error in window processor thread: {e}")
                time.sleep(1)
    
    def start(self):
        """Start the stream processor"""
        def signal_handler(signum, frame):
            logger.info("Received shutdown signal...")
            self.running = False
            self.consumer.close()
            self.producer.flush()
            self.producer.close()
            sys.exit(0)
        
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
        
        # Start window processor thread
        window_thread = threading.Thread(target=self.window_processor_thread, daemon=True)
        window_thread.start()
        
        logger.info("Starting stream processing...")
        
        try:
            for message in self.consumer:
                if not self.running:
                    break
                
                packet = message.value
                self.process_packet(packet)
                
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
    window_size = int(os.getenv("WINDOW_SIZE", "10"))
    slide_interval = int(os.getenv("SLIDE_INTERVAL", "1"))
    
    processor = StreamProcessor(
        bootstrap_servers=bootstrap_servers,
        window_size=window_size,
        slide_interval=slide_interval
    )
    
    processor.start()

if __name__ == "__main__":
    main()