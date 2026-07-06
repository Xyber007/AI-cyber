import os
import pickle
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

def generate_synthetic_data(num_samples=1000):
    """
    Generates synthetic feature records representing various cybersecurity incidents.
    Features:
    - event_count: total log lines in the session
    - unique_ips: number of distinct source IPs
    - unique_ports: number of distinct destination ports
    - failure_rate: proportion of event failures (logon failures, block actions, etc.)
    - payload_score: proportion of logs with SQL injection / code patterns
    - avg_packet_size: simulated average packet length (useful for DDoS/Exfiltration)
    - alert_count: number of raw IDS/critical signature hits
    """
    np.random.seed(42)
    
    # Attack classes
    # 0: Normal Traffic
    # 1: Brute Force
    # 2: Port Scan
    # 3: DDoS
    # 4: SQL Injection
    # 5: Botnet Activity
    
    data = []
    
    for _ in range(num_samples):
        # Choose a class
        cls = np.random.choice([0, 1, 2, 3, 4, 5], p=[0.35, 0.15, 0.15, 0.15, 0.10, 0.10])
        
        if cls == 0:  # Normal Traffic
            event_count = np.random.randint(10, 150)
            unique_ips = np.random.randint(1, 5)
            unique_ports = np.random.randint(1, 10)
            failure_rate = np.random.uniform(0.0, 0.05)  # very low failures
            payload_score = 0.0
            avg_packet_size = np.random.uniform(60, 200)
            alert_count = 0
            
        elif cls == 1:  # Brute Force
            event_count = np.random.randint(50, 500)
            unique_ips = 1  # typically 1 attacker IP
            unique_ports = np.random.randint(1, 3) # testing 1 or 2 logon services (ssh, rdp)
            failure_rate = np.random.uniform(0.85, 0.99) # high failure rate
            payload_score = 0.0
            avg_packet_size = np.random.uniform(40, 100)
            alert_count = np.random.randint(0, 5)
            
        elif cls == 2:  # Port Scan
            event_count = np.random.randint(200, 1000)
            unique_ips = np.random.randint(1, 3)
            unique_ports = np.random.randint(80, 500) # scanning many ports
            failure_rate = np.random.uniform(0.70, 0.95) # connection attempts rejected/failed
            payload_score = np.random.uniform(0.0, 0.05)
            avg_packet_size = np.random.uniform(40, 64) # small scan packets
            alert_count = np.random.randint(2, 20)
            
        elif cls == 3:  # DDoS
            event_count = np.random.randint(2000, 10000) # massive traffic
            unique_ips = np.random.randint(20, 200) if np.random.rand() > 0.5 else 1 # distributed or single-source DoS
            unique_ports = np.random.randint(1, 3) # flooding 1 port (e.g. port 80 or 443)
            failure_rate = np.random.uniform(0.10, 0.50)
            payload_score = 0.0
            avg_packet_size = np.random.uniform(500, 1500) # big payloads or generic flood
            alert_count = np.random.randint(5, 50)
            
        elif cls == 4:  # SQL Injection
            event_count = np.random.randint(5, 50) # low volume
            unique_ips = np.random.randint(1, 2)
            unique_ports = np.random.randint(1, 2) # usually targeting web port 80/443
            failure_rate = np.random.uniform(0.20, 0.80)
            payload_score = np.random.uniform(0.30, 0.90) # high payload signature match
            avg_packet_size = np.random.uniform(150, 400)
            alert_count = np.random.randint(1, 10)
            
        elif cls == 5:  # Botnet Activity
            event_count = np.random.randint(100, 2000)
            unique_ips = np.random.randint(5, 30) # multiple command and control IP matches
            unique_ports = np.random.randint(2, 10)
            failure_rate = np.random.uniform(0.10, 0.40)
            payload_score = np.random.uniform(0.05, 0.20)
            avg_packet_size = np.random.uniform(100, 300)
            alert_count = np.random.randint(5, 25)
            
        data.append([event_count, unique_ips, unique_ports, failure_rate, payload_score, avg_packet_size, alert_count, cls])
        
    cols = ["event_count", "unique_ips", "unique_ports", "failure_rate", "payload_score", "avg_packet_size", "alert_count", "label"]
    df = pd.DataFrame(data, columns=cols)
    return df

def train_and_save_model():
    print("Generating synthetic security dataset...")
    df = generate_synthetic_data(1500)
    
    X = df.drop("label", axis=1)
    y = df["label"]
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    print("Training RandomForest Security Classifier...")
    model = RandomForestClassifier(n_estimators=100, max_depth=8, random_state=42)
    model.fit(X_train, y_train)
    
    train_acc = model.score(X_train, y_train)
    test_acc = model.score(X_test, y_test)
    print(f"Model trained! Training Accuracy: {train_acc:.4f}, Test Accuracy: {test_acc:.4f}")
    
    # Save the model
    models_dir = os.path.join(os.path.dirname(__file__), "models")
    os.makedirs(models_dir, exist_ok=True)
    
    model_path = os.path.join(models_dir, "classifier.pkl")
    with open(model_path, "wb") as f:
        pickle.dump(model, f)
    print(f"Model successfully saved to {model_path}")

if __name__ == "__main__":
    train_and_save_model()
