#!/usr/bin/env python3
"""
Mitigation Service
Automated mitigation actions based on DDoS detection alerts
"""

import json
import time
import logging
import os
from datetime import datetime, timedelta
from typing import Dict, Any, Set
from collections import defaultdict
from kafka import KafkaConsumer, KafkaProducer
import threading
import signal
import sys

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class MitigationService:
    def __init__(self, 
                 bootstrap_servers: str = "localhost:9092",
                 alert_topic: str = "ddos_alerts",
                 mitigation_topic: str = "mitigation",
                 block_threshold: float = 0.7,
                 auto_unblock_time: int = 3600):  # 1 hour
        
        self.bootstrap_servers = bootstrap_servers
        self.alert_topic = alert_topic
        self.mitigation_topic = mitigation_topic
        self.block_threshold = block_threshold
        self.auto_unblock_time = auto_unblock_time
        self.running = True
        
        # Tracking structures
        self.blocked_ips: Dict[str, datetime] = {}
        self.ip_alert_counts: Dict[str, int] = defaultdict(int)
        self.ip_last_alert: Dict[str, datetime] = {}
        self.ip_scores: Dict[str, float] = {}
        
        # Mitigation statistics
        self.total_blocks = 0
        self.total_unblocks = 0
        self.false_positives = 0
        
        # Initialize Kafka consumer
        self.consumer = KafkaConsumer(
            alert_topic,
            bootstrap_servers=bootstrap_servers,
            value_deserializer=lambda m: json.loads(m.decode('utf-8')),
            group_id='mitigation_service',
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
        
        logger.info(f"MitigationService initialized - Threshold: {block_threshold}")
    
    def should_block_ip(self, src_ip: str, alert_data: Dict[str, Any]) -> bool:
        """Determine if an IP should be blocked based on alert data and history"""
        try:
            detection_score = alert_data.get('detection_score', 0.0)
            risk_level = alert_data.get('risk_level', 'low')
            confidence = alert_data.get('confidence', 0.0)
            
            # Don't block if already blocked
            if src_ip in self.blocked_ips:
                return False
            
            # Update IP tracking
            self.ip_alert_counts[src_ip] += 1
            self.ip_last_alert[src_ip] = datetime.now()
            self.ip_scores[src_ip] = max(self.ip_scores.get(src_ip, 0.0), detection_score)
            
            # Blocking criteria
            block_reasons = []
            
            # High detection score
            if detection_score >= self.block_threshold:
                block_reasons.append(f"High detection score: {detection_score:.3f}")
            
            # Critical or high risk level
            if risk_level in ['critical', 'high']:
                block_reasons.append(f"High risk level: {risk_level}")
            
            # Multiple alerts from same IP
            alert_count = self.ip_alert_counts[src_ip]
            if alert_count >= 3:
                block_reasons.append(f"Multiple alerts: {alert_count}")
            
            # High confidence detection
            if confidence >= 0.8 and detection_score >= 0.5:
                block_reasons.append(f"High confidence: {confidence:.3f}")
            
            # Rapid successive alerts (within 5 minutes)
            if alert_count >= 2:
                time_since_first = datetime.now() - self.ip_last_alert.get(src_ip, datetime.now())
                if time_since_first.total_seconds() <= 300:  # 5 minutes
                    block_reasons.append("Rapid successive alerts")
            
            should_block = len(block_reasons) > 0
            
            if should_block:
                logger.info(f"Decision: BLOCK {src_ip}")
                logger.info(f"Reasons: {', '.join(block_reasons)}")
            else:
                logger.debug(f"Decision: NOT BLOCK {src_ip} (score: {detection_score:.3f})")
            
            return should_block
            
        except Exception as e:
            logger.error(f"Error in blocking decision for {src_ip}: {e}")
            return False
    
    def block_ip(self, src_ip: str, reason: str, alert_data: Dict[str, Any]):
        """Execute IP blocking action"""
        try:
            current_time = datetime.now()
            
            # Add to blocked list
            self.blocked_ips[src_ip] = current_time
            self.total_blocks += 1
            
            # Create mitigation message
            mitigation_message = {
                "action": "block_ip",
                "src_ip": src_ip,
                "timestamp": current_time.isoformat(),
                "reason": reason,
                "detection_score": alert_data.get('detection_score', 0.0),
                "risk_level": alert_data.get('risk_level', 'unknown'),
                "alert_count": self.ip_alert_counts[src_ip],
                "auto_unblock_time": (current_time + timedelta(seconds=self.auto_unblock_time)).isoformat(),
                "mitigation_id": f"block_{src_ip}_{int(current_time.timestamp())}"
            }
            
            # Send mitigation action to Kafka
            self.producer.send(self.mitigation_topic, mitigation_message)
            
            logger.warning(f"BLOCKED IP: {src_ip} - Reason: {reason}")
            logger.info(f"Auto-unblock scheduled for: {mitigation_message['auto_unblock_time']}")
            
            # Simulate actual blocking action (in real implementation, this would
            # interface with firewall, load balancer, or network equipment)
            self.simulate_firewall_block(src_ip)
            
        except Exception as e:
            logger.error(f"Error blocking IP {src_ip}: {e}")
    
    def unblock_ip(self, src_ip: str, reason: str = "Auto-unblock"):
        """Execute IP unblocking action"""
        try:
            if src_ip not in self.blocked_ips:
                return
            
            current_time = datetime.now()
            block_time = self.blocked_ips[src_ip]
            block_duration = current_time - block_time
            
            # Remove from blocked list
            del self.blocked_ips[src_ip]
            self.total_unblocks += 1
            
            # Create unblock message
            unblock_message = {
                "action": "unblock_ip",
                "src_ip": src_ip,
                "timestamp": current_time.isoformat(),
                "reason": reason,
                "blocked_duration_seconds": int(block_duration.total_seconds()),
                "mitigation_id": f"unblock_{src_ip}_{int(current_time.timestamp())}"
            }
            
            # Send unblock action to Kafka
            self.producer.send(self.mitigation_topic, unblock_message)
            
            logger.info(f"UNBLOCKED IP: {src_ip} - Duration: {block_duration} - Reason: {reason}")
            
            # Simulate actual unblocking action
            self.simulate_firewall_unblock(src_ip)
            
        except Exception as e:
            logger.error(f"Error unblocking IP {src_ip}: {e}")
    
    def simulate_firewall_block(self, src_ip: str):
        """Simulate firewall blocking (placeholder for real implementation)"""
        # In a real implementation, this would interface with:
        # - iptables: subprocess.run(['iptables', '-A', 'INPUT', '-s', src_ip, '-j', 'DROP'])
        # - pfSense API
        # - AWS WAF
        # - Cloudflare API
        # - Load balancer configuration
        logger.debug(f"[SIMULATION] Added firewall rule to block {src_ip}")
    
    def simulate_firewall_unblock(self, src_ip: str):
        """Simulate firewall unblocking (placeholder for real implementation)"""
        # In a real implementation, this would remove blocking rules
        logger.debug(f"[SIMULATION] Removed firewall rule for {src_ip}")
    
    def cleanup_old_tracking_data(self):
        """Clean up old tracking data to prevent memory leaks"""
        current_time = datetime.now()
        cutoff_time = current_time - timedelta(hours=24)
        
        # Clean up old alert tracking
        ips_to_remove = []
        for src_ip, last_alert in self.ip_last_alert.items():
            if last_alert < cutoff_time:
                ips_to_remove.append(src_ip)
        
        for src_ip in ips_to_remove:
            if src_ip not in self.blocked_ips:  # Don't clean up blocked IPs
                del self.ip_last_alert[src_ip]
                if src_ip in self.ip_alert_counts:
                    del self.ip_alert_counts[src_ip]
                if src_ip in self.ip_scores:
                    del self.ip_scores[src_ip]
        
        logger.debug(f"Cleaned up tracking data for {len(ips_to_remove)} IPs")
    
    def check_auto_unblock(self):
        """Check for IPs that should be automatically unblocked"""
        current_time = datetime.now()
        ips_to_unblock = []
        
        for src_ip, block_time in self.blocked_ips.items():
            time_blocked = current_time - block_time
            if time_blocked.total_seconds() >= self.auto_unblock_time:
                ips_to_unblock.append(src_ip)
        
        for src_ip in ips_to_unblock:
            self.unblock_ip(src_ip, "Auto-unblock (time expired)")
    
    def process_alert(self, alert_data: Dict[str, Any]):
        """Process a DDoS alert and take appropriate mitigation action"""
        try:
            src_ip = alert_data.get('src_ip', '')
            if not src_ip:
                logger.warning("Alert received without source IP")
                return
            
            detection_score = alert_data.get('detection_score', 0.0)
            risk_level = alert_data.get('risk_level', 'unknown')
            
            logger.info(f"Processing alert: {src_ip} - Score: {detection_score:.3f}, Risk: {risk_level}")
            
            # Check if IP should be blocked
            if self.should_block_ip(src_ip, alert_data):
                reason = f"DDoS detection (score: {detection_score:.3f}, risk: {risk_level})"
                self.block_ip(src_ip, reason, alert_data)
            
        except Exception as e:
            logger.error(f"Error processing alert: {e}")
    
    def get_mitigation_stats(self) -> Dict[str, Any]:
        """Get current mitigation statistics"""
        current_time = datetime.now()
        
        # Calculate average block duration for unblocked IPs
        avg_block_duration = 0
        if self.total_unblocks > 0:
            # This is simplified - in practice you'd track actual durations
            avg_block_duration = self.auto_unblock_time
        
        return {
            "currently_blocked": len(self.blocked_ips),
            "total_blocks": self.total_blocks,
            "total_unblocks": self.total_unblocks,
            "false_positives": self.false_positives,
            "blocked_ips": list(self.blocked_ips.keys()),
            "avg_block_duration_seconds": avg_block_duration,
            "last_update": current_time.isoformat()
        }
    
    def maintenance_thread(self):
        """Background thread for maintenance tasks"""
        while self.running:
            try:
                # Check for auto-unblocks
                self.check_auto_unblock()
                
                # Clean up old tracking data
                self.cleanup_old_tracking_data()
                
                # Log statistics periodically
                if time.time() % 300 < 60:  # Every 5 minutes
                    stats = self.get_mitigation_stats()
                    logger.info(f"Mitigation stats: {stats['currently_blocked']} blocked, "
                              f"{stats['total_blocks']} total blocks")
                
                time.sleep(60)  # Run maintenance every minute
                
            except Exception as e:
                logger.error(f"Error in maintenance thread: {e}")
                time.sleep(60)
    
    def start(self):
        """Start the mitigation service"""
        def signal_handler(signum, frame):
            logger.info("Received shutdown signal...")
            self.running = False
            
            # Unblock all IPs before shutdown (optional)
            if os.getenv("UNBLOCK_ON_SHUTDOWN", "false").lower() == "true":
                for src_ip in list(self.blocked_ips.keys()):
                    self.unblock_ip(src_ip, "Service shutdown")
            
            self.consumer.close()
            self.producer.flush()
            self.producer.close()
            sys.exit(0)
        
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
        
        # Start maintenance thread
        maintenance_thread = threading.Thread(target=self.maintenance_thread, daemon=True)
        maintenance_thread.start()
        
        logger.info("Starting mitigation service...")
        
        try:
            for message in self.consumer:
                if not self.running:
                    break
                
                alert_data = message.value
                self.process_alert(alert_data)
                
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
    block_threshold = float(os.getenv("BLOCK_THRESHOLD", "0.7"))
    auto_unblock_time = int(os.getenv("AUTO_UNBLOCK_TIME", "3600"))
    
    service = MitigationService(
        bootstrap_servers=bootstrap_servers,
        block_threshold=block_threshold,
        auto_unblock_time=auto_unblock_time
    )
    
    service.start()

if __name__ == "__main__":
    main()