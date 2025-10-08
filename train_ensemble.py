import pandas as pd
import numpy as np
import pickle
import joblib
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.feature_extraction import FeatureHasher
import warnings
warnings.filterwarnings('ignore')

class EnhancedPhishingDetector:
    def __init__(self):
        self.ensemble_model = None
        self.feature_names = []
        self.threat_intelligence = {}
        
    def load_threat_intelligence(self):
        """Load real-time threat intelligence"""
        from threat_feeds.openphish_client import OpenPhishClient
        from threat_feeds.phishtank_client import PhishTankClient
        
        openphish = OpenPhishClient()
        phishtank = PhishTankClient()
        
        openphish_urls = openphish.fetch_phishing_urls()
        phishtank_urls = phishtank.fetch_phishing_urls()
        
        # Create lookup dictionary for fast threat intelligence checks
        self.threat_intelligence = {}
        for url_data in openphish_urls + phishtank_urls:
            self.threat_intelligence[url_data['url']] = {
                'source': url_data.get('source', 'unknown'),
                'timestamp': url_data.get('timestamp', ''),
                'verified': url_data.get('verified', 'no')
            }
    
    def extract_enhanced_features(self, url):
        """Extract features including threat intelligence"""
        features = {}
        
        # Basic URL features (same as before)
        features['url_len'] = len(url)
        features['length_url'] = len(url)
        features['ip'] = 1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0
        features['nb_dots'] = url.count('.')
        features['nb_hyphens'] = url.count('-')
        features['nb_at'] = url.count('@')
        features['nb_qm'] = url.count('?')
        features['nb_and'] = url.count('&')
        features['nb_eq'] = url.count('=')
        features['nb_slash'] = url.count('/')
        features['nb_www'] = 1 if 'www.' in url else 0
        features['nb_com'] = 1 if '.com' in url else 0
        
        # Threat intelligence features
        features['in_openphish'] = 1 if any(url in ti_url for ti_url in self.threat_intelligence.keys() if 'openphish' in self.threat_intelligence[ti_url].get('source', '')) else 0
        features['in_phishtank'] = 1 if any(url in ti_url for ti_url in self.threat_intelligence.keys() if 'phishtank' in self.threat_intelligence[ti_url].get('source', '')) else 0
        features['in_any_threat_feed'] = 1 if features['in_openphish'] or features['in_phishtank'] else 0
        
        # Domain features
        try:
            te = tldextract.extract(url)
            features['length_hostname'] = len(te.domain) + len(te.suffix)
            features['nb_subdomains'] = len(te.subdomain.split('.')) if te.subdomain else 0
            features['shortening_service'] = 1 if any(short in url for short in ['bit.ly', 'goo.gl', 'tinyurl', 't.co']) else 0
        except:
            features['length_hostname'] = 0
            features['nb_subdomains'] = 0
            features['shortening_service'] = 0
        
        return features
    
    def train_ensemble(self, csv_path):
        """Train ensemble model with combined dataset"""
        print("Loading enhanced dataset...")
        df = pd.read_csv(csv_path)
        
        # Prepare features
        print("Extracting enhanced features...")
        rows = []
        for u in df['url']:
            f = self.extract_enhanced_features(u)
            rows.append(f)
        
        X = pd.DataFrame(rows)
        y = df['label']
        
        self.feature_names = X.columns.tolist()
        
        # Train/test split
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        print("Training ensemble model...")
        
        # Load your original model
        try:
            with open('models/phishing_model.pkl', 'rb') as f:
                original_model_data = pickle.load(f)
            original_model = original_model_data['model']
            print("✓ Loaded original model")
        except:
            print("⚠️ Could not load original model")
            original_model = RandomForestClassifier(n_estimators=100, random_state=42)
        
        # Create new model
        new_model = RandomForestClassifier(
            n_estimators=150,
            max_depth=25,
            min_samples_split=3,
            min_samples_leaf=1,
            class_weight='balanced',
            random_state=42
        )
        
        # Create ensemble
        self.ensemble_model = VotingClassifier(
            estimators=[
                ('original', original_model),
                ('enhanced', new_model)
            ],
            voting='soft',
            weights=[1, 2]  # Give more weight to the enhanced model
        )
        
        self.ensemble_model.fit(X_train, y_train)
        
        # Evaluate
        y_pred = self.ensemble_model.predict(X_test)
        y_prob = self.ensemble_model.predict_proba(X_test)[:, 1]
        
        print("\n=== ENSEMBLE MODEL EVALUATION ===")
        print(classification_report(y_test, y_pred))
        print(f"ROC AUC Score: {roc_auc_score(y_test, y_prob):.4f}")
        
        return self.ensemble_model
    
    def save_ensemble_model(self, filepath):
        """Save the ensemble model"""
        model_data = {
            'ensemble_model': self.ensemble_model,
            'feature_names': self.feature_names,
            'threat_intelligence': self.threat_intelligence
        }
        joblib.dump(model_data, filepath)
        print(f"Ensemble model saved to {filepath}")
    
    def load_ensemble_model(self, filepath):
        """Load the ensemble model"""
        model_data = joblib.load(filepath)
        self.ensemble_model = model_data['ensemble_model']
        self.feature_names = model_data['feature_names']
        self.threat_intelligence = model_data.get('threat_intelligence', {})
        print(f"Ensemble model loaded from {filepath}")

def main():
    # First collect threat intelligence data
    from collect_threat_data import collect_threat_intelligence
    collect_threat_intelligence()
    
    # Train enhanced model
    detector = EnhancedPhishingDetector()
    detector.load_threat_intelligence()
    detector.train_ensemble('data/combined_dataset.csv')
    
    # Save ensemble model
    os.makedirs('models', exist_ok=True)
    detector.save_ensemble_model('models/ensemble_model.pkl')
    
    print("\n" + "="*50)
    print("ENSEMBLE TRAINING COMPLETED!")
    print("="*50)

if __name__ == "__main__":
    import os
    import re
    import tldextract
    main()