#!/usr/bin/env python3
"""
Threat Data Collection Script for Scam/Legit Website Detector
Collects data from multiple sources for training ML model
"""

import requests
import pandas as pd
import time
import random
from urllib.parse import urlparse
import os
import csv
from datetime import datetime
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class ThreatDataCollector:
    def __init__(self):
        self.data_dir = "data"
        self.output_file = os.path.join(self.data_dir, "combined_dataset.csv")
        os.makedirs(self.data_dir, exist_ok=True)
        
        # User agents for requests
        self.user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        ]

    def get_headers(self):
        return {
            'User-Agent': random.choice(self.user_agents),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
        }

    def load_existing_datasets(self):
        """Load existing phishing datasets"""
        phishing_data = []
        
        # Load OpenPhish data
        openphish_path = os.path.join(self.data_dir, "openphish_data.csv")
        if os.path.exists(openphish_path):
            try:
                df = pd.read_csv(openphish_path)
                if 'url' in df.columns:
                    phishing_data.extend([(url, 1) for url in df['url'].dropna().unique()])
                    logger.info(f"Loaded {len(df)} URLs from OpenPhish")
            except Exception as e:
                logger.error(f"Error loading OpenPhish data: {e}")
        
        # Load PhishTank data
        phishtank_path = os.path.join(self.data_dir, "phishtank_data.csv")
        if os.path.exists(phishtank_path):
            try:
                df = pd.read_csv(phishtank_path)
                if 'url' in df.columns:
                    phishing_data.extend([(url, 1) for url in df['url'].dropna().unique()])
                    logger.info(f"Loaded {len(df)} URLs from PhishTank")
            except Exception as e:
                logger.error(f"Error loading PhishTank data: {e}")
        
        # Load Kaggle phishing dataset
        kaggle_path = os.path.join(self.data_dir, "dataset_phishing.csv")
        if os.path.exists(kaggle_path):
            try:
                df = pd.read_csv(kaggle_path)
                # Assuming the dataset has 'url' and 'label' columns
                if 'url' in df.columns and 'label' in df.columns:
                    for _, row in df.iterrows():
                        label = 1 if str(row['label']).lower() in ['phishing', 'malicious', '1', 'true'] else 0
                        phishing_data.append((row['url'], label))
                    logger.info(f"Loaded {len(df)} URLs from Kaggle dataset")
            except Exception as e:
                logger.error(f"Error loading Kaggle data: {e}")
        
        return phishing_data

    def fetch_tranco_top_domains(self, count=10000):
        """Fetch top legitimate domains from Tranco list"""
        logger.info(f"Fetching top {count} domains from Tranco...")
        
        legit_data = []
        try:
            # Tranco list download (you might need to adjust this based on current availability)
            tranco_url = f"https://tranco-list.eu/top-{count}"
            response = requests.get(tranco_url, headers=self.get_headers(), timeout=30)
            
            if response.status_code == 200:
                lines = response.text.strip().split('\n')
                for line in lines[:count]:
                    parts = line.split(',')
                    if len(parts) >= 2:
                        domain = parts[1].strip()
                        if domain and '.' in domain:
                            legit_data.append((f"https://{domain}", 0))
                
                logger.info(f"Fetched {len(legit_data)} legitimate domains from Tranco")
            else:
                logger.warning(f"Tranco request failed. Using fallback legitimate domains.")
                # Fallback: use common legitimate domains
                legit_data = self.get_fallback_legit_domains(count)
                
        except Exception as e:
            logger.error(f"Error fetching Tranco data: {e}")
            legit_data = self.get_fallback_legit_domains(count)
        
        return legit_data

    def get_fallback_legit_domains(self, count=1000):
        """Fallback legitimate domains if Tranco fails"""
        common_domains = [
            "google.com", "youtube.com", "facebook.com", "amazon.com", "wikipedia.org",
            "twitter.com", "instagram.com", "linkedin.com", "microsoft.com", "apple.com",
            "netflix.com", "github.com", "stackoverflow.com", "reddit.com", "whatsapp.com",
            "tiktok.com", "spotify.com", "adobe.com", "cloudflare.com", "wordpress.org",
            "blogger.com", "ebay.com", "paypal.com", "dropbox.com", "quora.com",
            "medium.com", "airbnb.com", "booking.com", "cnn.com", "bbc.com",
            "nytimes.com", "washingtonpost.com", "theguardian.com", "forbes.com",
            "bloomberg.com", "reuters.com", "espn.com", "nba.com", "nfl.com",
            "weather.com", "accuweather.com", "imdb.com", "rottentomatoes.com"
        ]
        
        legit_data = []
        for domain in common_domains[:min(count, len(common_domains))]:
            legit_data.append((f"https://{domain}", 0))
        
        # Generate variations
        variations = 0
        while len(legit_data) < count and variations < 1000:
            domain = random.choice(common_domains)
            subdomain = random.choice(['www', 'mail', 'blog', 'news', 'shop', 'store', 'support', 'help', 'docs'])
            legit_data.append((f"https://{subdomain}.{domain}", 0))
            variations += 1
        
        logger.info(f"Generated {len(legit_data)} fallback legitimate domains")
        return legit_data

    def simulate_job_portal_scams(self, count=500):
        """Simulate job portal scam URLs (since real ones might be hard to get)"""
        logger.info(f"Generating {count} simulated job portal scam URLs...")
        
        scam_patterns = [
            "careers-{company}.com", "jobs-{company}.net", "hiring-{company}.org",
            "recruitment-{company}.com", "apply-{company}.net", "workfromhome-{company}.com",
            "remotejobs-{company}.net", "instanthire-{company}.com", "quickcareers-{company}.org",
            "jobportal-{company}.com", "employment-{company}.net", "vacancies-{company}.com"
        ]
        
        legitimate_companies = [
            "google", "microsoft", "amazon", "apple", "meta", "netflix", "tesla", "ibm",
            "oracle", "intel", "cisco", "dell", "hp", "salesforce", "adobe", "spotify",
            "airbnb", "uber", "lyft", "twitter", "linkedin", "github", "stackoverflow"
        ]
        
        scam_data = []
        for _ in range(count):
            pattern = random.choice(scam_patterns)
            company = random.choice(legitimate_companies)
            domain = pattern.format(company=company)
            # Add some random characters to make it look more like actual scam domains
            if random.random() > 0.7:
                domain = domain.replace('.com', f"{random.randint(100, 999)}.com")
            scam_data.append((f"http://{domain}", 1))
        
        return scam_data

    def enhance_with_scamadviser_patterns(self, existing_phishing_data, count=1000):
        """Enhance with ScamAdviser-like patterns"""
        logger.info(f"Enhancing with {count} ScamAdviser-like scam patterns...")
        
        scam_templates = [
            "secure-login-{rand}.com", "verify-account-{rand}.net", "banking-auth-{rand}.org",
            "payment-confirm-{rand}.com", "account-update-{rand}.net", "security-alert-{rand}.com",
            "password-reset-{rand}.org", "login-verify-{rand}.com", "authenticate-{rand}.net",
            "confirm-identity-{rand}.com", "wallet-connect-{rand}.net", "crypto-verify-{rand}.com"
        ]
        
        enhanced_data = []
        for _ in range(count):
            template = random.choice(scam_templates)
            rand_str = ''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=8))
            domain = template.format(rand=rand_str)
            enhanced_data.append((f"http://{domain}", 1))
        
        return existing_phishing_data + enhanced_data

    def extract_features_from_url(self, url):
        """Extract basic features from URL for dataset enrichment"""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            features = {
                'url_length': len(url),
                'domain_length': len(domain),
                'num_hyphens': domain.count('-'),
                'num_dots': domain.count('.'),
                'has_https': 1 if parsed.scheme == 'https' else 0,
                'has_ip': 1 if any(part.isdigit() for part in domain.split('.')) else 0,
                'special_chars': sum(1 for char in domain if not char.isalnum() and char not in '.-'),
                'is_shortened': 1 if any(service in domain for service in ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly']) else 0
            }
            return features
        except:
            return {}

    def create_combined_dataset(self):
        """Create combined dataset from all sources"""
        logger.info("Starting data collection...")
        
        all_data = []
        
        # 1. Load existing phishing datasets
        existing_data = self.load_existing_datasets()
        all_data.extend(existing_data)
        
        # 2. Add legitimate domains from Tranco
        legit_data = self.fetch_tranco_top_domains(10000)
        all_data.extend(legit_data)
        
        # 3. Add job portal scams
        job_scams = self.simulate_job_portal_scams(500)
        all_data.extend(job_scams)
        
        # 4. Enhance with ScamAdviser patterns
        all_data = self.enhance_with_scamadviser_patterns(all_data, 1000)
        
        # Remove duplicates
        unique_data = list(set(all_data))
        logger.info(f"Total unique URLs collected: {len(unique_data)}")
        
        # Create DataFrame
        df = pd.DataFrame(unique_data, columns=['url', 'label'])
        
        # Shuffle the dataset
        df = df.sample(frac=1, random_state=42).reset_index(drop=True)
        
        # Add basic features
        logger.info("Extracting URL features...")
        features_list = []
        for url in df['url']:
            features_list.append(self.extract_features_from_url(url))
        
        # Add features to DataFrame
        features_df = pd.DataFrame(features_list)
        df = pd.concat([df, features_df], axis=1)
        
        # Save combined dataset
        df.to_csv(self.output_file, index=False)
        logger.info(f"Combined dataset saved to {self.output_file}")
        
        # Print dataset statistics
        scam_count = df['label'].sum()
        legit_count = len(df) - scam_count
        
        print("\n" + "="*50)
        print("DATASET STATISTICS")
        print("="*50)
        print(f"Total URLs: {len(df)}")
        print(f"Scam/Phishing URLs: {scam_count}")
        print(f"Legitimate URLs: {legit_count}")
        print(f"Scam ratio: {scam_count/len(df)*100:.2f}%")
        print(f"Legit ratio: {legit_count/len(df)*100:.2f}%")
        print("="*50)
        
        return df

    def validate_dataset(self, df):
        """Validate the generated dataset"""
        logger.info("Validating dataset...")
        
        # Check for null values
        null_count = df.isnull().sum().sum()
        if null_count > 0:
            logger.warning(f"Dataset contains {null_count} null values")
        
        # Check label distribution
        label_counts = df['label'].value_counts()
        logger.info(f"Label distribution:\n{label_counts}")
        
        # Check URL format
        valid_urls = df['url'].apply(lambda x: isinstance(x, str) and len(x) > 0).sum()
        logger.info(f"Valid URLs: {valid_urls}/{len(df)}")
        
        return valid_urls == len(df)

def main():
    """Main function to run data collection"""
    print("Starting Threat Data Collection for ML Training")
    print("Sources: Kaggle + OpenPhish + PhishTank + ScamAdviser + Job Scams + Tranco")
    print("="*60)
    
    collector = ThreatDataCollector()
    
    try:
        # Create combined dataset
        df = collector.create_combined_dataset()
        
        # Validate dataset
        if collector.validate_dataset(df):
            print("✅ Dataset validation successful!")
        else:
            print("⚠️  Dataset validation found some issues")
        
        print(f"\n🎯 Next step: Run 'python train_model.py' to train the ML model")
        
    except Exception as e:
        logger.error(f"Data collection failed: {e}")
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    main()