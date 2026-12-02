import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest

class PacketSentryAnomalyDetector:
    def __init__(self, contamination=0.10, random_state=42):
        """
        Unsupervised Isolation Forest Anomaly Detector (SRS 3.4).
        Contamination target set for max 20% false positive rate allowance.
        """
        self.model = IsolationForest(
            n_estimators=100, 
            contamination=contamination, 
            random_state=random_state
        )
        self.feature_columns = ['packet_count', 'avg_packet_size', 'protocol_type', 'talk_frequency']

    def train_baseline(self, df_traffic: pd.DataFrame):
        """Train model on baseline header traffic features."""
        X = df_traffic[self.feature_columns]
        self.model.fit(X)
        print("[+] Isolation Forest baseline model trained successfully.")

    def detect_anomalies(self, df_traffic: pd.DataFrame) -> pd.DataFrame:
        """
        Evaluate traffic flows and generate advisory alerts.
        Adheres to safety boundary: flags potential issues without blocking traffic.
        """
        df = df_traffic.copy()
        X = df[self.feature_columns]
        
        df['anomaly_score'] = self.model.decision_function(X)
        df['is_anomaly'] = self.model.predict(X)
        
        anomalies = df[df['is_anomaly'] == -1]
        
        print(f"\n--- ANOMALY DETECTION REPORT ---")
        print(f"Total Traffic Flows Evaluated: {len(df)}")
        print(f"Potential Anomalies Detected: {len(anomalies)}")
        
        if not anomalies.empty:
            print("\n[!] ADVISORY ALERTS (Review Required):")
            for idx, row in anomalies.iterrows():
                print(f"  - ALERT [Potential Issue]: Host {row['src_ip']} -> {row['dst_ip']} | "
                      f"Packets: {int(row['packet_count'])}, Avg Size: {int(row['avg_packet_size'])}B | "
                      f"Anomaly Score: {row['anomaly_score']:.4f}")
        else:
            print("[+] Traffic normal. No anomalies flagged.")
            
        return df

# Prototype Test Harness for Section 5
if __name__ == "__main__":
    np.random.seed(42)
    normal_traffic = pd.DataFrame({
        'src_ip': ['192.168.1.10'] * 90,
        'dst_ip': ['10.0.0.1'] * 90,
        'packet_count': np.random.normal(50, 5, 90),
        'avg_packet_size': np.random.normal(500, 20, 90),
        'protocol_type': [8] * 90,  # TCP
        'talk_frequency': np.random.normal(10, 1, 90)
    })

    anomalous_traffic = pd.DataFrame({
        'src_ip': ['192.168.1.50', '192.168.1.99'],
        'dst_ip': ['10.0.0.255', '8.8.8.8'],
        'packet_count': [9],          # Spike vs. tiny probe
        'avg_packet_size': ,        # Large payload vs. micro-packet
        'protocol_type': [10, 11],             # UDP / ICMP
        'talk_frequency': [11]            
    })

    full_dataset = pd.concat([normal_traffic, anomalous_traffic], ignore_index=True)

    detector = PacketSentryAnomalyDetector(contamination=0.05)
    detector.train_baseline(full_dataset)
    detector.detect_anomalies(full_dataset)