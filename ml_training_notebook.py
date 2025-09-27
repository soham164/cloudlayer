#!/usr/bin/env python3
"""
DDoS Detection Model Training
Jupyter notebook for training ML models on network traffic data
"""

# %% [markdown]
# # DDoS Detection Model Training
# 
# This notebook demonstrates how to train machine learning models for DDoS detection
# using network flow features similar to those extracted by our stream processor.

# %%
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split, cross_val_score, GridSearchCV
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score, roc_curve
import joblib
import warnings
warnings.filterwarnings('ignore')

# Set style for plots
plt.style.use('seaborn-v0_8')
sns.set_palette("husl")

# %% [markdown]
# ## 1. Data Generation and Loading
# 
# Since we don't have access to the actual CICDDoS/CICIDS dataset, we'll generate
# synthetic data that matches the features our pipeline extracts.

# %%
def generate_synthetic_data(n_samples=10000, test_size=0.2, random_state=42):
    """
    Generate synthetic network flow data similar to real DDoS datasets
    """
    np.random.seed(random_state)
    
    # Calculate split
    n_normal = int(n_samples * 0.7)
    n_ddos = n_samples - n_normal
    
    data = []
    labels = []
    
    # Generate normal traffic
    for i in range(n_normal):
        # Normal traffic characteristics
        packet_count = np.random.poisson(25)  # Lower packet count
        byte_count = packet_count * np.random.normal(800, 200)  # Reasonable packet sizes
        avg_packet_size = byte_count / max(packet_count, 1)
        unique_dst_count = min(packet_count, np.random.poisson(3))  # Few destinations
        unique_dst_ports = min(packet_count, np.random.poisson(2))  # Few ports
        packet_rate = packet_count / 10.0  # 10-second window
        byte_rate = byte_count / 10.0
        avg_ttl = np.random.normal(64, 8)
        min_packet_size = max(40, avg_packet_size - np.random.exponential(200))
        max_packet_size = avg_packet_size + np.random.exponential(300)
        std_packet_size = np.random.exponential(100)
        port_entropy = np.random.exponential(1.5)  # Low entropy for normal traffic
        protocol_diversity = np.random.beta(1, 3)  # Low diversity
        
        # Protocol distribution for normal traffic
        tcp_count = int(packet_count * np.random.beta(7, 3))
        udp_count = int(packet_count * np.random.beta(2, 5))
        icmp_count = packet_count - tcp_count - udp_count
        icmp_count = max(0, icmp_count)
        
        # TCP flags for normal traffic
        syn_count = int(tcp_count * np.random.beta(1, 9))  # Few SYN packets
        ack_count = int(tcp_count * np.random.beta(8, 2))  # Many ACK packets
        rst_count = int(tcp_count * np.random.beta(1, 19))  # Few RST packets
        fin_count = int(tcp_count * np.random.beta(1, 9))   # Few FIN packets
        
        # Derived features
        syn_ratio = syn_count / max(packet_count, 1)
        dst_diversity = unique_dst_count / max(packet_count, 1)
        
        row = [
            packet_count, byte_count, avg_packet_size, unique_dst_count, unique_dst_ports,
            packet_rate, byte_rate, avg_ttl, min_packet_size, max_packet_size, std_packet_size,
            port_entropy, protocol_diversity, tcp_count, udp_count, icmp_count,
            syn_count, ack_count, rst_count, fin_count, syn_ratio, dst_diversity
        ]
        
        data.append(row)
        labels.append(0)  # Normal traffic
    
    # Generate DDoS attack traffic
    attack_types = ['syn_flood', 'udp_flood', 'icmp_flood', 'volumetric']
    
    for i in range(n_ddos):
        attack_type = np.random.choice(attack_types)
        
        if attack_type == 'syn_flood':
            # SYN flood characteristics
            packet_count = np.random.poisson(200)  # High packet count
            avg_packet_size = np.random.normal(60, 10)  # Small packets (SYN packets)
            byte_count = packet_count * avg_packet_size
            unique_dst_count = 1  # Single target
            unique_dst_ports = 1  # Single port (usually 80 or 443)
            packet_rate = packet_count / 10.0
            byte_rate = byte_count / 10.0
            avg_ttl = np.random.normal(48, 12)  # Potentially spoofed, lower TTL
            min_packet_size = avg_packet_size - 5
            max_packet_size = avg_packet_size + 5
            std_packet_size = np.random.exponential(5)  # Low variance
            port_entropy = np.random.exponential(0.5)  # Very low entropy
            protocol_diversity = 0.1  # Very low diversity (mostly TCP)
            
            tcp_count = int(packet_count * 0.95)
            udp_count = int(packet_count * 0.03)
            icmp_count = packet_count - tcp_count - udp_count
            
            # High SYN ratio for SYN flood
            syn_count = int(tcp_count * np.random.beta(9, 1))
            ack_count = int(tcp_count * np.random.beta(1, 9))  # Few ACKs
            rst_count = int(tcp_count * np.random.beta(2, 8))
            fin_count = int(tcp_count * np.random.beta(1, 19))
            
        elif attack_type == 'udp_flood':
            # UDP flood characteristics
            packet_count = np.random.poisson(300)
            avg_packet_size = np.random.normal(512, 100)
            byte_count = packet_count * avg_packet_size
            unique_dst_count = np.random.poisson(1.2)  # Usually single target
            unique_dst_ports = np.random.poisson(2)
            packet_rate = packet_count / 10.0
            byte_rate = byte_count / 10.0
            avg_ttl = np.random.normal(52, 15)
            min_packet_size = avg_packet_size - 50
            max_packet_size = avg_packet_size + 50
            std_packet_size = np.random.exponential(30)
            port_entropy = np.random.exponential(0.8)
            protocol_diversity = 0.1
            
            tcp_count = int(packet_count * 0.05)
            udp_count = int(packet_count * 0.93)
            icmp_count = packet_count - tcp_count - udp_count
            
            syn_count = int(tcp_count * np.random.beta(1, 9))
            ack_count = int(tcp_count * np.random.beta(1, 9))
            rst_count = int(tcp_count * np.random.beta(1, 19))
            fin_count = int(tcp_count * np.random.beta(1, 19))
            
        elif attack_type == 'icmp_flood':
            # ICMP flood characteristics
            packet_count = np.random.poisson(250)
            avg_packet_size = np.random.normal(84, 20)  # ICMP ping size
            byte_count = packet_count * avg_packet_size
            unique_dst_count = 1
            unique_dst_ports = 0  # ICMP doesn't use ports
            packet_rate = packet_count / 10.0
            byte_rate = byte_count / 10.0
            avg_ttl = np.random.normal(50, 18)
            min_packet_size = avg_packet_size - 10
            max_packet_size = avg_packet_size + 10
            std_packet_size = np.random.exponential(10)
            port_entropy = 0  # No ports in ICMP
            protocol_diversity = 0.0
            
            tcp_count = 0
            udp_count = 0
            icmp_count = packet_count
            
            syn_count = ack_count = rst_count = fin_count = 0
            
        else:  # volumetric
            # Volumetric attack
            packet_count = np.random.poisson(400)
            avg_packet_size = np.random.normal(1200, 200)  # Large packets
            byte_count = packet_count * avg_packet_size
            unique_dst_count = np.random.poisson(1.5)
            unique_dst_ports = np.random.poisson(3)
            packet_rate = packet_count / 10.0
            byte_rate = byte_count / 10.0
            avg_ttl = np.random.normal(45, 20)
            min_packet_size = avg_packet_size - 100
            max_packet_size = avg_packet_size + 100
            std_packet_size = np.random.exponential(80)
            port_entropy = np.random.exponential(1.2)
            protocol_diversity = np.random.beta(2, 3)
            
            tcp_count = int(packet_count * np.random.beta(6, 4))
            udp_count = int(packet_count * np.random.beta(4, 6))
            icmp_count = packet_count - tcp_count - udp_count
            
            syn_count = int(tcp_count * np.random.beta(3, 7))
            ack_count = int(tcp_count * np.random.beta(5, 5))
            rst_count = int(tcp_count * np.random.beta(2, 8))
            fin_count = int(tcp_count * np.random.beta(2, 8))
        
        # Derived features
        syn_ratio = syn_count / max(packet_count, 1)
        dst_diversity = unique_dst_count / max(packet_count, 1)
        
        row = [
            packet_count, byte_count, avg_packet_size, unique_dst_count, unique_dst_ports,
            packet_rate, byte_rate, avg_ttl, min_packet_size, max_packet_size, std_packet_size,
            port_entropy, protocol_diversity, tcp_count, udp_count, icmp_count,
            syn_count, ack_count, rst_count, fin_count, syn_ratio, dst_diversity
        ]
        
        data.append(row)
        labels.append(1)  # DDoS attack
    
    # Create DataFrame
    feature_names = [
        'packet_count', 'byte_count', 'avg_packet_size', 'unique_dst_count', 'unique_dst_ports',
        'packet_rate', 'byte_rate', 'avg_ttl', 'min_packet_size', 'max_packet_size', 'std_packet_size',
        'port_entropy', 'protocol_diversity', 'tcp_count', 'udp_count', 'icmp_count',
        'syn_count', 'ack_count', 'rst_count', 'fin_count', 'syn_ratio', 'dst_diversity'
    ]
    
    df = pd.DataFrame(data, columns=feature_names)
    df['label'] = labels
    
    return df

# %%
# Generate synthetic dataset
print("Generating synthetic network traffic dataset...")
df = generate_synthetic_data(n_samples=20000, random_state=42)

print(f"Dataset shape: {df.shape}")
print(f"Normal traffic samples: {(df['label'] == 0).sum()}")
print(f"DDoS attack samples: {(df['label'] == 1).sum()}")
print(f"Class distribution: {df['label'].value_counts(normalize=True)}")

# Display first few rows
df.head()

# %% [markdown]
# ## 2. Exploratory Data Analysis

# %%
# Basic statistics
print("Dataset Statistics:")
print(df.describe())

# %%
# Visualize class distribution
plt.figure(figsize=(12, 8))

# Class distribution
plt.subplot(2, 3, 1)
df['label'].value_counts().plot(kind='bar', color=['skyblue', 'coral'])
plt.title('Class Distribution')
plt.xlabel('Class (0=Normal, 1=DDoS)')
plt.ylabel('Count')

# Packet count distribution by class
plt.subplot(2, 3, 2)
df.boxplot(column='packet_count', by='label', ax=plt.gca())
plt.title('Packet Count by Class')
plt.suptitle('')

# Byte rate distribution by class
plt.subplot(2, 3, 3)
df.boxplot(column='byte_rate', by='label', ax=plt.gca())
plt.title('Byte Rate by Class')
plt.suptitle('')

# SYN ratio distribution by class
plt.subplot(2, 3, 4)
df.boxplot(column='syn_ratio', by='label', ax=plt.gca())
plt.title('SYN Ratio by Class')
plt.suptitle('')

# Port entropy distribution by class
plt.subplot(2, 3, 5)
df.boxplot(column='port_entropy', by='label', ax=plt.gca())
plt.title('Port Entropy by Class')
plt.suptitle('')

# Protocol diversity distribution by class
plt.subplot(2, 3, 6)
df.boxplot(column='protocol_diversity', by='label', ax=plt.gca())
plt.title('Protocol Diversity by Class')
plt.suptitle('')

plt.tight_layout()
plt.show()

# %%
# Correlation matrix
plt.figure(figsize=(14, 12))
correlation_matrix = df.corr()
sns.heatmap(correlation_matrix, annot=True, cmap='coolwarm', center=0, fmt='.2f')
plt.title('Feature Correlation Matrix')
plt.tight_layout()
plt.show()

# %% [markdown]
# ## 3. Data Preprocessing

# %%
# Separate features and labels
X = df.drop('label', axis=1)
y = df['label']

# Split the data
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print(f"Training set shape: {X_train.shape}")
print(f"Test set shape: {X_test.shape}")
print(f"Training set class distribution: {y_train.value_counts(normalize=True)}")

# %%
# Feature scaling
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

print("Features scaled using StandardScaler")

# %% [markdown]
# ## 4. Model Training and Evaluation

# %%
# Initialize models
models = {
    'Random Forest': RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1),
    'XGBoost': XGBClassifier(random_state=42, eval_metric='logloss'),
    'Logistic Regression': LogisticRegression(random_state=42, max_iter=1000),
    'SVM': SVC(random_state=42, probability=True)
}

# Train and evaluate models
model_results = {}

for name, model in models.items():
    print(f"\nTraining {name}...")
    
    # Use scaled data for SVM and Logistic Regression, original for tree-based
    if name in ['SVM', 'Logistic Regression']:
        X_train_model = X_train_scaled
        X_test_model = X_test_scaled
    else:
        X_train_model = X_train
        X_test_model = X_test
    
    # Train model
    model.fit(X_train_model, y_train)
    
    # Make predictions
    y_pred = model.predict(X_test_model)
    y_pred_proba = model.predict_proba(X_test_model)[:, 1]
    
    # Calculate metrics
    auc_score = roc_auc_score(y_test, y_pred_proba)
    
    # Cross-validation
    cv_scores = cross_val_score(model, X_train_model, y_train, cv=5, scoring='roc_auc')
    
    model_results[name] = {
        'model': model,
        'y_pred': y_pred,
        'y_pred_proba': y_pred_proba,
        'auc_score': auc_score,
        'cv_mean': cv_scores.mean(),
        'cv_std': cv_scores.std()
    }
    
    print(f"{name} - AUC: {auc_score:.4f}")
    print(f"{name} - CV AUC: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

# %%
# Detailed evaluation of best model
best_model_name = max(model_results.keys(), key=lambda k: model_results[k]['auc_score'])
best_model = model_results[best_model_name]['model']
best_y_pred = model_results[best_model_name]['y_pred']
best_y_pred_proba = model_results[best_model_name]['y_pred_proba']

print(f"\nBest Model: {best_model_name}")
print(f"AUC Score: {model_results[best_model_name]['auc_score']:.4f}")

# Classification report
print("\nClassification Report:")
print(classification_report(y_test, best_y_pred, target_names=['Normal', 'DDoS']))

# Confusion matrix
plt.figure(figsize=(12, 5))

plt.subplot(1, 2, 1)
cm = confusion_matrix(y_test, best_y_pred)
sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', xticklabels=['Normal', 'DDoS'], yticklabels=['Normal', 'DDoS'])
plt.title(f'Confusion Matrix - {best_model_name}')
plt.ylabel('True Label')
plt.xlabel('Predicted Label')

# ROC curve
plt.subplot(1, 2, 2)
for name, results in model_results.items():
    fpr, tpr, _ = roc_curve(y_test, results['y_pred_proba'])
    plt.plot(fpr, tpr, label=f"{name} (AUC = {results['auc_score']:.3f})")

plt.plot([0, 1], [0, 1], 'k--', alpha=0.5)
plt.xlabel('False Positive Rate')
plt.ylabel('True Positive Rate')
plt.title('ROC Curves')
plt.legend()
plt.grid(True, alpha=0.3)

plt.tight_layout()
plt.show()

# %% [markdown]
# ## 5. Feature Importance Analysis

# %%
# Feature importance (for tree-based models)
if hasattr(best_model, 'feature_importances_'):
    feature_importance = pd.DataFrame({
        'feature': X.columns,
        'importance': best_model.feature_importances_
    }).sort_values('importance', ascending=False)
    
    plt.figure(figsize=(10, 8))
    sns.barplot(data=feature_importance.head(15), x='importance', y='feature', palette='viridis')
    plt.title(f'Top 15 Feature Importances - {best_model_name}')
    plt.xlabel('Importance')
    plt.tight_layout()
    plt.show()
    
    print("Top 10 Most Important Features:")
    print(feature_importance.head(10))

# %% [markdown]
# ## 6. Model Hyperparameter Tuning

# %%
# Hyperparameter tuning for the best model
print(f"\nHyperparameter tuning for {best_model_name}...")

if best_model_name == 'Random Forest':
    param_grid = {
        'n_estimators': [100, 200, 300],
        'max_depth': [10, 20, None],
        'min_samples_split': [2, 5, 10],
        'min_samples_leaf': [1, 2, 4]
    }
elif best_model_name == 'XGBoost':
    param_grid = {
        'n_estimators': [100, 200, 300],
        'max_depth': [3, 6, 10],
        'learning_rate': [0.01, 0.1, 0.2],
        'subsample': [0.8, 0.9, 1.0]
    }
else:
    param_grid = {}

if param_grid:
    # Use appropriate data for the model
    if best_model_name in ['SVM', 'Logistic Regression']:
        X_train_tuning = X_train_scaled
        X_test_tuning = X_test_scaled
    else:
        X_train_tuning = X_train
        X_test_tuning = X_test
    
    # Grid search with smaller parameter space due to computational constraints
    grid_search = GridSearchCV(
        models[best_model_name],
        param_grid,
        cv=3,  # Reduced CV folds for faster computation
        scoring='roc_auc',
        n_jobs=-1,
        verbose=1
    )
    
    grid_search.fit(X_train_tuning, y_train)
    
    # Best model
    tuned_model = grid_search.best_estimator_
    tuned_y_pred_proba = tuned_model.predict_proba(X_test_tuning)[:, 1]
    tuned_auc = roc_auc_score(y_test, tuned_y_pred_proba)
    
    print(f"Best parameters: {grid_search.best_params_}")
    print(f"Tuned model AUC: {tuned_auc:.4f}")
    print(f"Improvement: {tuned_auc - model_results[best_model_name]['auc_score']:.4f}")
    
    # Use tuned model if it's better
    if tuned_auc > model_results[best_model_name]['auc_score']:
        final_model = tuned_model
        final_scaler = scaler if best_model_name in ['SVM', 'Logistic Regression'] else None
        print("Using tuned model as final model")
    else:
        final_model = best_model
        final_scaler = scaler if best_model_name in ['SVM', 'Logistic Regression'] else None
        print("Using original model as final model")
else:
    final_model = best_model
    final_scaler = scaler if best_model_name in ['SVM', 'Logistic Regression'] else None

# %% [markdown]
# ## 7. Model Persistence

# %%
# Save the final model and preprocessing components
import os
os.makedirs('models', exist_ok=True)

# Prepare model data for saving
model_data = {
    'model': final_model,
    'scaler': final_scaler,
    'feature_names': list(X.columns),
    'model_type': best_model_name,
    'performance': {
        'auc_score': model_results[best_model_name]['auc_score'],
        'cv_mean': model_results[best_model_name]['cv_mean'],
        'cv_std': model_results[best_model_name]['cv_std']
    },
    'training_info': {
        'n_samples': len(df),
        'n_features': len(X.columns),
        'class_distribution': df['label'].value_counts().to_dict(),
        'timestamp': pd.Timestamp.now().isoformat()
    }
}

# Save model
model_path = 'models/ddos_model.joblib'
joblib.dump(model_data, model_path)
print(f"Model saved to {model_path}")

# Save feature names for reference
with open('models/feature_names.txt', 'w') as f:
    for feature in X.columns:
        f.write(f"{feature}\n")

print("Feature names saved to models/feature_names.txt")

# %% [markdown]
# ## 8. Model Testing and Validation

# %%
# Test loading the saved model
loaded_model_data = joblib.load(model_path)
loaded_model = loaded_model_data['model']
loaded_scaler = loaded_model_data['scaler']
loaded_feature_names = loaded_model_data['feature_names']

print("Model loaded successfully!")
print(f"Model type: {loaded_model_data['model_type']}")
print(f"Feature count: {len(loaded_feature_names)}")
print(f"Training AUC: {loaded_model_data['performance']['auc_score']:.4f}")

# %%
# Test prediction with loaded model
# Use appropriate data transformation
if loaded_scaler is not None:
    X_test_final = loaded_scaler.transform(X_test)
else:
    X_test_final = X_test

# Make predictions
test_predictions = loaded_model.predict_proba(X_test_final)[:, 1]
test_auc = roc_auc_score(y_test, test_predictions)

print(f"Loaded model test AUC: {test_auc:.4f}")

# Example predictions
sample_indices = [0, 1, 2, 3, 4]
print("\nSample predictions:")
for i in sample_indices:
    true_label = y_test.iloc[i]
    pred_score = test_predictions[i]
    pred_label = 1 if pred_score > 0.5 else 0
    print(f"Sample {i}: True={true_label}, Predicted={pred_label}, Score={pred_score:.3f}")

# %% [markdown]
# ## 9. Performance Analysis

# %%
# Threshold analysis
thresholds = np.arange(0.1, 1.0, 0.05)
threshold_results = []

for threshold in thresholds:
    y_pred_threshold = (test_predictions > threshold).astype(int)
    
    # Calculate metrics
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred_threshold).ravel()
    
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    
    threshold_results.append({
        'threshold': threshold,
        'precision': precision,
        'recall': recall,
        'f1': f1,
        'fpr': fpr,
        'tp': tp,
        'fp': fp,
        'tn': tn,
        'fn': fn
    })

threshold_df = pd.DataFrame(threshold_results)

# Plot threshold analysis
plt.figure(figsize=(12, 8))

plt.subplot(2, 2, 1)
plt.plot(threshold_df['threshold'], threshold_df['precision'], label='Precision', marker='o')
plt.plot(threshold_df['threshold'], threshold_df['recall'], label='Recall', marker='s')
plt.plot(threshold_df['threshold'], threshold_df['f1'], label='F1-Score', marker='^')
plt.xlabel('Threshold')
plt.ylabel('Score')
plt.title('Precision, Recall, and F1-Score vs Threshold')
plt.legend()
plt.grid(True, alpha=0.3)

plt.subplot(2, 2, 2)
plt.plot(threshold_df['threshold'], threshold_df['fpr'], label='False Positive Rate', marker='o', color='red')
plt.xlabel('Threshold')
plt.ylabel('False Positive Rate')
plt.title('False Positive Rate vs Threshold')
plt.legend()
plt.grid(True, alpha=0.3)

plt.subplot(2, 2, 3)
plt.plot(threshold_df['fpr'], threshold_df['recall'], marker='o')
plt.xlabel('False Positive Rate')
plt.ylabel('True Positive Rate (Recall)')
plt.title('ROC-like Curve (Threshold Variation)')
plt.grid(True, alpha=0.3)

plt.subplot(2, 2, 4)
plt.bar(range(len(threshold_results[:5])), [r['f1'] for r in threshold_results[:5]], 
        tick_label=[f"{r['threshold']:.2f}" for r in threshold_results[:5]])
plt.xlabel('Threshold')
plt.ylabel('F1-Score')
plt.title('F1-Score for First 5 Thresholds')
plt.xticks(rotation=45)

plt.tight_layout()
plt.show()

# Find optimal threshold based on F1-score
optimal_threshold_idx = threshold_df['f1'].idxmax()
optimal_threshold = threshold_df.iloc[optimal_threshold_idx]

print(f"\nOptimal threshold (F1-score): {optimal_threshold['threshold']:.3f}")
print(f"Precision: {optimal_threshold['precision']:.3f}")
print(f"Recall: {optimal_threshold['recall']:.3f}")
print(f"F1-Score: {optimal_threshold['f1']:.3f}")
print(f"False Positive Rate: {optimal_threshold['fpr']:.3f}")

# %% [markdown]
# ## 10. Model Interpretability

# %%
# SHAP analysis (if available)
try:
    import shap
    
    # Create explainer
    if best_model_name in ['Random Forest', 'XGBoost']:
        explainer = shap.TreeExplainer(final_model)
        if loaded_scaler is not None:
            shap_values = explainer.shap_values(X_test_final[:100])  # Sample for speed
        else:
            shap_values = explainer.shap_values(X_test.iloc[:100])
        
        # Summary plot
        plt.figure(figsize=(10, 6))
        if isinstance(shap_values, list):
            shap_values = shap_values[1]  # Use positive class for binary classification
        
        shap.summary_plot(shap_values, X_test.iloc[:100], feature_names=X.columns, show=False)
        plt.title('SHAP Feature Importance Summary')
        plt.tight_layout()
        plt.show()
        
    print("SHAP analysis completed")
    
except ImportError:
    print("SHAP not available. Install with: pip install shap")
except Exception as e:
    print(f"SHAP analysis failed: {e}")

# %%
# Feature statistics by class for interpretability
feature_stats = pd.DataFrame()

for feature in X.columns[:10]:  # Top 10 features for brevity
    normal_mean = df[df['label'] == 0][feature].mean()
    ddos_mean = df[df['label'] == 1][feature].mean()
    
    feature_stats = pd.concat([feature_stats, pd.DataFrame({
        'feature': [feature],
        'normal_mean': [normal_mean],
        'ddos_mean': [ddos_mean],
        'ratio': [ddos_mean / normal_mean if normal_mean != 0 else np.inf]
    })], ignore_index=True)

feature_stats = feature_stats.sort_values('ratio', ascending=False)
print("\nFeature Statistics (Normal vs DDoS):")
print(feature_stats)

# %% [markdown]
# ## 11. Production Readiness Check

# %%
# Create a production-ready prediction function
def predict_ddos(flow_features, model_data, threshold=0.7):
    """
    Production-ready function to predict DDoS attacks
    
    Args:
        flow_features: dict with feature names as keys
        model_data: loaded model data from joblib
        threshold: detection threshold
    
    Returns:
        dict with prediction results
    """
    try:
        model = model_data['model']
        scaler = model_data['scaler']
        feature_names = model_data['feature_names']
        
        # Extract features in correct order
        feature_vector = []
        for feature_name in feature_names:
            feature_vector.append(flow_features.get(feature_name, 0.0))
        
        # Convert to numpy array and reshape
        X = np.array(feature_vector).reshape(1, -1)
        
        # Apply scaling if needed
        if scaler is not None:
            X = scaler.transform(X)
        
        # Make prediction
        prediction_proba = model.predict_proba(X)[0]
        prediction_score = prediction_proba[1]  # DDoS probability
        prediction = 1 if prediction_score > threshold else 0
        
        return {
            'prediction': prediction,
            'score': prediction_score,
            'confidence': max(prediction_proba),
            'threshold': threshold,
            'risk_level': 'critical' if prediction_score > 0.9 else 
                         'high' if prediction_score > 0.7 else
                         'medium' if prediction_score > 0.5 else 'low'
        }
        
    except Exception as e:
        return {
            'prediction': 0,
            'score': 0.0,
            'confidence': 0.0,
            'error': str(e)
        }

# Test the production function
sample_flow = {
    'packet_count': 250,
    'byte_count': 15000,
    'avg_packet_size': 60,
    'unique_dst_count': 1,
    'unique_dst_ports': 1,
    'packet_rate': 25.0,
    'byte_rate': 1500.0,
    'avg_ttl': 48,
    'min_packet_size': 55,
    'max_packet_size': 65,
    'std_packet_size': 3,
    'port_entropy': 0.2,
    'protocol_diversity': 0.1,
    'tcp_count': 240,
    'udp_count': 8,
    'icmp_count': 2,
    'syn_count': 228,
    'ack_count': 12,
    'rst_count': 0,
    'fin_count': 0,
    'syn_ratio': 0.912,
    'dst_diversity': 0.004
}

result = predict_ddos(sample_flow, loaded_model_data)
print("\nProduction function test:")
print(f"Sample flow prediction: {result}")

# %% [markdown]
# ## Summary
# 
# This notebook demonstrates the complete pipeline for training a DDoS detection model:
# 
# 1. **Data Generation**: Created synthetic network flow data matching real-world characteristics
# 2. **EDA**: Analyzed feature distributions and relationships
# 3. **Preprocessing**: Applied feature scaling and data splitting
# 4. **Model Training**: Trained multiple ML models (Random Forest, XGBoost, etc.)
# 5. **Evaluation**: Compared models using AUC, precision, recall, and F1-score
# 6. **Hyperparameter Tuning**: Optimized the best performing model
# 7. **Model Persistence**: Saved the trained model for production use
# 8. **Threshold Analysis**: Analyzed different detection thresholds
# 9. **Interpretability**: Analyzed feature importance and model behavior
# 10. **Production Readiness**: Created a production-ready prediction function
# 
# The trained model can now be used in the real-time DDoS detection pipeline.

print("\n" + "="*50)
print("MODEL TRAINING COMPLETE")
print("="*50)
print(f"Final model: {best_model_name}")
print(f"Model AUC: {model_results[best_model_name]['auc_score']:.4f}")
print(f"Optimal threshold: {optimal_threshold['threshold']:.3f}")
print(f"Model saved to: {model_path}")
print("="*50)