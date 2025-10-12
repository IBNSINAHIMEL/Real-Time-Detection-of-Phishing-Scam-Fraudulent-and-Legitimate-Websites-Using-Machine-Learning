from flask import Flask, render_template, request, jsonify
import pickle
import joblib
import os
import pandas as pd
import tldextract
import re
from urllib.parse import urlparse
import requests
import concurrent.futures

app = Flask(__name__)

# Google Safe Browsing API Configuration
GOOGLE_SAFE_BROWSING_API_KEY = "AIzaSyB6vzz-SpCUVzB5nXdx9Mjag6Wg6cCH3Ok"
GOOGLE_SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

# List of trusted subdomain providers
TRUSTED_SUBDOMAIN_PROVIDERS = {
    'blogspot.com': 'Google Blogger',
    'wordpress.com': 'WordPress',
    'github.io': 'GitHub Pages',
    'netlify.app': 'Netlify',
    'herokuapp.com': 'Heroku',
    'webflow.io': 'Webflow',
    'wixsite.com': 'Wix',
    'tumblr.com': 'Tumblr',
    'medium.com': 'Medium',
    'weebly.com': 'Weebly'
}

def is_valid_url(url):
    """
    Validate if the input is a proper URL
    """
    try:
        # Basic check for URL structure
        if not re.match(r'^https?://', url):
            return False
        
        parsed = urlparse(url)
        
        # Check if it has a valid domain
        if not parsed.netloc:
            return False
        
        # Check if domain has at least one dot (except localhost)
        if '.' not in parsed.netloc and parsed.netloc != 'localhost':
            return False
        
        # Check for minimum domain length
        domain_parts = parsed.netloc.split('.')
        if len(domain_parts) < 2:
            return False
        
        # Check if TLD is reasonable (at least 2 characters for real domains)
        tld = domain_parts[-1]
        if len(tld) < 2 and tld not in ['io', 'ai', 'tv']:  # Allow common short TLDs
            return False
            
        return True
    except:
        return False

def check_google_safe_browsing(url):
    """Check URL against Google Safe Browsing API"""
    try:
        # Extract domain for broader checking
        parsed = urlparse(url)
        domain = parsed.netloc
        
        payload = {
            "client": {
                "clientId": "phishing-detector",
                "clientVersion": "1.0.0"
            },
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [
                    {"url": url},
                    {"url": f"https://{domain}"}  # Also check domain
                ]
            }
        }
        
        response = requests.post(
            f"{GOOGLE_SAFE_BROWSING_URL}?key={GOOGLE_SAFE_BROWSING_API_KEY}",
            json=payload,
            timeout=5  # 5 second timeout
        )
        
        if response.status_code == 200:
            data = response.json()
            return {
                'safe_browsing_result': data,
                'is_threat': 'matches' in data and len(data['matches']) > 0,
                'threat_types': [match['threatType'] for match in data.get('matches', [])],
                'cacheDuration': data.get('cacheDuration', '300s'),
                'success': True
            }
        else:
            print(f"Google Safe Browsing API error: {response.status_code}")
            return {
                'error': f"API error: {response.status_code}", 
                'is_threat': False,
                'success': False
            }
            
    except requests.exceptions.Timeout:
        return {
            'error': 'Google Safe Browsing API timeout', 
            'is_threat': False,
            'success': False
        }
    except Exception as e:
        print(f"Google Safe Browsing failed: {e}")
        return {
            'error': str(e), 
            'is_threat': False,
            'success': False
        }

def is_suspicious_heuristic(url):
    """Enhanced heuristic detection for common phishing patterns"""
    # Convert to lowercase for case-insensitive matching
    url_lower = url.lower()
    
    # Typosquatting patterns (character substitution)
    typosquatting_patterns = [
        'paypa1', 'paypa1', 'paypai', 'paypai', 'paypai1',  # PayPal variants
        'facebok', 'faceb00k', 'facebo0k', 'facbook',  # Facebook variants  
        'g00gle', 'go0gle', 'goggle', 'goog1e',  # Google variants
        'micr0soft', 'micros0ft', 'microsoft',  # Microsoft variants
        'app1e', 'appie', 'aple',  # Apple variants
        'amaz0n', 'amazon', 'amazn',  # Amazon variants
        'netf1ix', 'netfl1x', 'netflx',  # Netflix variants
        'linked1n', 'linkedin', 'linkdin',  # LinkedIn variants
        'tw1tter', 'twiter', 'twtter',  # Twitter variants
    ]
    
    # Common phishing keywords in domains
    phishing_keywords = [
        'login-', 'verify-', 'secure-', 'account-', 'banking-', 'auth-',
        'validation-', 'confirm-', 'update-', 'security-', 'alert-',
        'signin-', 'password-', 'recover-', 'wallet-', 'payment-',
        'online-', 'web-', 'portal-', 'service-', 'support-'
    ]
    
    # Suspicious TLDs often used in phishing
    suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.xyz', '.top', '.club', '.loan']
    
    # URL shorteners (often used to hide phishing URLs)
    url_shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd']
    
    # Check for typosquatting
    if any(pattern in url_lower for pattern in typosquatting_patterns):
        return True
        
    # Check for phishing keywords in domain
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    if any(keyword in domain for keyword in phishing_keywords):
        return True
        
    # Check for suspicious TLDs
    if any(domain.endswith(tld) for tld in suspicious_tlds):
        return True
        
    # Check for URL shorteners
    if any(shortener in domain for shortener in url_shorteners):
        return True
        
    # Check for excessive hyphens (common in phishing domains)
    if domain.count('-') > 3:
        return True
        
    # Check for number substitutions in common brands
    brand_patterns = [
        (r'paypal', r'paypa[0-9il]'),
        (r'facebook', r'facebo[0-9ok]'),
        (r'google', r'goo[0-9gl]e'),
        (r'microsoft', r'micros[0-9o]ft'),
        (r'apple', r'app[0-9il]e'),
        (r'amazon', r'amaz[0-9o]n'),
        (r'netflix', r'netfl[0-9i]x'),
    ]
    
    for brand, pattern in brand_patterns:
        if re.search(pattern, domain):
            return True
    
    return False

def extract_basic_url_features(url):
    """Extract basic features from URL for real-time prediction"""
    features = {}
    
    # Basic URL features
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
    
    # Domain features
    try:
        te = tldextract.extract(url)
        features['length_hostname'] = len(te.domain) + len(te.suffix)
        features['nb_subdomains'] = len(te.subdomain.split('.')) if te.subdomain else 0
        features['shortening_service'] = 1 if any(short in url for short in ['bit.ly', 'goo.gl', 'tinyurl', 't.co']) else 0
        
        # Check if it's a trusted subdomain provider
        full_domain = f"{te.domain}.{te.suffix}"
        features['trusted_subdomain'] = 1 if full_domain in TRUSTED_SUBDOMAIN_PROVIDERS else 0
        features['subdomain_provider'] = TRUSTED_SUBDOMAIN_PROVIDERS.get(full_domain, '')
        
    except:
        features['length_hostname'] = 0
        features['nb_subdomains'] = 0
        features['shortening_service'] = 0
        features['trusted_subdomain'] = 0
        features['subdomain_provider'] = ''
    
    # Set default values for other features
    default_features = {
        'nb_underscore': 0, 'nb_tilde': 0, 'nb_percent': 0, 'nb_star': 0,
        'nb_colon': 0, 'nb_comma': 0, 'nb_semicolumn': 0, 'nb_dollar': 0,
        'nb_space': 0, 'nb_dslash': 0, 'http_in_path': 0, 'https_token': 0,
        'ratio_digits_url': 0, 'ratio_digits_host': 0, 'punycode': 0, 'port': 0,
        'tld_in_path': 0, 'tld_in_subdomain': 0, 'abnormal_subdomain': 0,
        'prefix_suffix': 0, 'random_domain': 0, 'path_extension': 0,
        'nb_redirection': 0, 'nb_external_redirection': 0, 'length_words_raw': 0,
        'char_repeat': 0, 'shortest_words_raw': 0, 'shortest_word_host': 0,
        'shortest_word_path': 0, 'longest_words_raw': 0, 'longest_word_host': 0,
        'longest_word_path': 0, 'avg_words_raw': 0, 'avg_word_host': 0,
        'avg_word_path': 0, 'phish_hints': 0, 'domain_in_brand': 0,
        'brand_in_subdomain': 0, 'brand_in_path': 0, 'suspectous_tld': 0,
        'statistical_report': 0, 'nb_hyperlinks': 0, 'ratio_inthyperlinks': 0,
        'ratio_exthyperlinks': 0, 'ratio_nullhyperlinks': 0, 'nb_extcss': 0,
        'ratio_intRedirection': 0, 'ratio_extRedirection': 0, 'ratio_interrors': 0,
        'ratio_exterrors': 0, 'login_form': 0, 'external_favicon': 0,
        'links_in_tags': 0, 'submit_email': 0, 'ratio_intMedia': 0,
        'ratio_extMedia': 0, 'sfh': 0, 'iframe': 0, 'popup_window': 0,
        'safe_anchor': 0, 'onmouseover': 0, 'right_clic': 0, 'empty_title': 0,
        'domain_in_title': 0, 'domain_with_copyright': 0, 'whois_registered_domain': 0,
        'domain_registration_length': 0, 'domain_age': 0, 'web_traffic': 0,
        'dns_record': 0, 'google_index': 0, 'page_rank': 0
    }
    
    features.update(default_features)
    return features

def is_trusted_subdomain(url):
    """Check if URL uses a trusted subdomain provider"""
    try:
        te = tldextract.extract(url)
        full_domain = f"{te.domain}.{te.suffix}"
        return full_domain in TRUSTED_SUBDOMAIN_PROVIDERS, TRUSTED_SUBDOMAIN_PROVIDERS.get(full_domain)
    except:
        return False, None

def get_confidence_label(probability, predicted_class):
    """Convert probability to meaningful confidence labels"""
    if predicted_class == "legitimate":
        if probability > 0.8:
            return "✅ HIGH CONFIDENCE - LEGITIMATE"
        elif probability > 0.6:
            return "✅ MODERATE CONFIDENCE - LEGITIMATE" 
        elif probability > 0.4:
            return "⚠️ LOW CONFIDENCE - LIKELY LEGITIMATE"
        else:
            return "🔶 VERY LOW CONFIDENCE - VERIFY MANUALLY"
    else:  # phishing
        if probability > 0.8:
            return "🚨 HIGH CONFIDENCE - PHISHING"
        elif probability > 0.6:
            return "⚠️ MODERATE CONFIDENCE - LIKELY PHISHING"
        else:
            return "🟡 SUSPICIOUS - FURTHER ANALYSIS NEEDED"

def hybrid_prediction(url, features):
    """Make prediction using both models with fallback - IMPROVED VERSION"""
    results = {}
    
    # Try ensemble model first
    if 'ensemble' in models_loaded:
        try:
            feature_vector = []
            for feature_name in feature_names['ensemble']:
                feature_vector.append(features.get(feature_name, 0))
            
            prediction = models_loaded['ensemble'].predict([feature_vector])[0]
            probabilities = models_loaded['ensemble'].predict_proba([feature_vector])[0]
            
            # Get probability for the predicted class
            probability = probabilities[prediction]
            
            # Use the new confidence label system
            class_label = "phishing" if prediction == 1 else "legitimate"
            confidence = get_confidence_label(probability, class_label)
                
            results['ensemble'] = {
                'prediction': prediction,
                'probability': float(probability),  # Convert to native Python float
                'confidence': confidence,
                'class_label': class_label
            }
            print(f"🔍 Ensemble model: {class_label} with probability {probability:.2%} -> {confidence}")
            
        except Exception as e:
            print(f"Ensemble model error: {e}")
    
    # Fallback to original model
    if 'original' in models_loaded and not results.get('ensemble'):
        try:
            feature_vector = []
            for feature_name in feature_names['original']:
                feature_vector.append(features.get(feature_name, 0))
            
            prediction = models_loaded['original'].predict([feature_vector])[0]
            probabilities = models_loaded['original'].predict_proba([feature_vector])[0]
            
            # Get probability for the predicted class
            probability = probabilities[prediction]
            
            # Use the new confidence label system
            class_label = "phishing" if prediction == 1 else "legitimate"
            confidence = get_confidence_label(probability, class_label)
                
            results['original'] = {
                'prediction': prediction,
                'probability': float(probability),  # Convert to native Python float
                'confidence': confidence,
                'class_label': class_label
            }
            print(f"🔍 Original model: {class_label} with probability {probability:.2%} -> {confidence}")
            
        except Exception as e:
            print(f"Original model error: {e}")
    
    return results

def debug_model_prediction(url):
    """Debug function to understand model predictions"""
    print(f"\n🔧 DEBUGGING PREDICTION FOR: {url}")
    
    features = extract_basic_url_features(url)
    print(f"📊 Features extracted: {len(features)} features")
    
    # Show some key features
    key_features = ['url_len', 'nb_dots', 'nb_hyphens', 'length_hostname', 'nb_subdomains']
    for kf in key_features:
        print(f"   {kf}: {features.get(kf, 'N/A')}")
    
    # Test both models if available
    if 'ensemble' in models_loaded:
        try:
            feature_vector = []
            for feature_name in feature_names['ensemble']:
                feature_vector.append(features.get(feature_name, 0))
            
            prediction = models_loaded['ensemble'].predict([feature_vector])[0]
            probabilities = models_loaded['ensemble'].predict_proba([feature_vector])[0]
            
            print(f"🎯 Ensemble Model:")
            print(f"   Prediction: {prediction} ({'phishing' if prediction == 1 else 'legitimate'})")
            print(f"   Probabilities: [legitimate: {probabilities[0]:.2%}, phishing: {probabilities[1]:.2%}]")
            
        except Exception as e:
            print(f"❌ Ensemble model debug error: {e}")
    
    if 'original' in models_loaded:
        try:
            feature_vector = []
            for feature_name in feature_names['original']:
                feature_vector.append(features.get(feature_name, 0))
            
            prediction = models_loaded['original'].predict([feature_vector])[0]
            probabilities = models_loaded['original'].predict_proba([feature_vector])[0]
            
            print(f"🎯 Original Model:")
            print(f"   Prediction: {prediction} ({'phishing' if prediction == 1 else 'legitimate'})")
            print(f"   Probabilities: [legitimate: {probabilities[0]:.2%}, phishing: {probabilities[1]:.2%}]")
            
        except Exception as e:
            print(f"❌ Original model debug error: {e}")
    
    print("🔧 DEBUG COMPLETE\n")

def hybrid_scan_url(url, features):
    """Hybrid scanning: Google Safe Browsing + ML fallback + Heuristic - IMPROVED"""
    print(f"🔍 Scanning: {url}")
    results = {
        'google_safe_browsing': None,
        'ml_prediction': None,
        'final_verdict': None,
        'confidence': None,
        'scan_method': None,
        'threat_types': [],
        'probability': None,
        'class_label': None
    }
    
    # Check heuristic first - if suspicious, mark as phishing immediately
    heuristic_result = is_suspicious_heuristic(url)
    if heuristic_result:
        print(f"🔍 Heuristic detection flagged as suspicious: {url}")
        results['final_verdict'] = True  # Phishing
        results['confidence'] = "🚨 HIGH CONFIDENCE - PHISHING (Heuristic)"
        results['scan_method'] = 'heuristic'
        results['probability'] = 0.85  # Estimated high confidence for heuristic
        results['class_label'] = 'phishing'
        return results
    
    # Method 1: Try Google Safe Browsing first (with timeout)
    try:
        google_result = check_google_safe_browsing(url)
        results['google_safe_browsing'] = google_result
        print(f"🔍 Google Safe Browsing result: {google_result}")
        if google_result.get('is_threat'):
            results['final_verdict'] = True  # Phishing
            results['confidence'] = "🚨 VERY HIGH CONFIDENCE - PHISHING (Google Safe Browsing)"
            results['scan_method'] = 'google_safe_browsing'
            results['threat_types'] = google_result.get('threat_types', [])
            results['probability'] = 0.95  # Very high confidence for Google
            results['class_label'] = 'phishing'
            return results
            
    except Exception as e:
        print(f"Google Safe Browsing exception: {e}")
        results['google_safe_browsing'] = {'error': str(e), 'is_threat': False, 'success': False}
    
    # Method 2: Fallback to ML model
    ml_results = hybrid_prediction(url, features)
    
    if 'ensemble' in ml_results:
        ml_result = ml_results['ensemble']
        results['ml_prediction'] = ml_result
        results['final_verdict'] = bool(ml_result['prediction'])
        results['confidence'] = ml_result['confidence']
        results['scan_method'] = 'ml_model'
        results['probability'] = ml_result['probability']
        results['class_label'] = ml_result['class_label']
        results['model_used'] = 'ensemble'
    elif 'original' in ml_results:
        ml_result = ml_results['original']
        results['ml_prediction'] = ml_result
        results['final_verdict'] = bool(ml_result['prediction'])
        results['confidence'] = ml_result['confidence']
        results['scan_method'] = 'ml_model'
        results['probability'] = ml_result['probability']
        results['class_label'] = ml_result['class_label']
        results['model_used'] = 'original'
    else:
        # If both fail, use basic heuristic as final fallback
        results['final_verdict'] = is_suspicious_heuristic(url)
        results['confidence'] = "🟡 MEDIUM CONFIDENCE - HEURISTIC FALLBACK"
        results['scan_method'] = 'heuristic_fallback'
        results['probability'] = 0.5
        results['class_label'] = 'phishing' if results['final_verdict'] else 'legitimate'
    
    return results

# Load both models
MODEL_PATHS = {
    'original': 'models/phishing_model.pkl',
    'ensemble': 'models/ensemble_model.pkl'
}

models_loaded = {}
feature_names = {}
threat_intelligence = {}

# Load original model
if os.path.exists(MODEL_PATHS['original']):
    try:
        with open(MODEL_PATHS['original'], 'rb') as f:
            data = pickle.load(f)
        models_loaded['original'] = data['model']
        feature_names['original'] = data['feature_names']
        print("✓ Original model loaded")
    except Exception as e:
        print(f"❌ Error loading original model: {e}")

# Load ensemble model (if available)
if os.path.exists(MODEL_PATHS['ensemble']):
    try:
        model_data = joblib.load(MODEL_PATHS['ensemble'])
        models_loaded['ensemble'] = model_data['ensemble_model']
        feature_names['ensemble'] = model_data['feature_names']
        threat_intelligence = model_data.get('threat_intelligence', {})
        print("✓ Ensemble model loaded")
        print("✓ Threat intelligence loaded")
        # After model loading, test the debug function
        print("🧪 Testing debug function with x.com...")
        debug_model_prediction("https://x.com")
    except Exception as e:
        print(f"❌ Error loading ensemble model: {e}")
else:
    print("ℹ️  Ensemble model not found. Using original model only.")

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan_url():
    if not models_loaded:
        return jsonify({
            'error': 'No models loaded. Please train the model first.'
        }), 500
    
    data = request.get_json()
    url_input = data.get('url', '').strip()
    
    if not url_input:
        return jsonify({'error': 'URL is required'}), 400
    
    try:
        # Add protocol if missing for validation
        test_url = url_input
        if not url_input.startswith(('http://', 'https://')):
            test_url = 'https://' + url_input
        
        # Validate URL before processing
        if not is_valid_url(test_url):
            return jsonify({
                'error': 'Invalid URL format. Please enter a valid website address (e.g., example.com or https://example.com)'
            }), 400
        
        # Use the validated URL
        url = test_url
        
        # Check if it's a trusted subdomain first
        is_trusted, provider = is_trusted_subdomain(url)
        
        # Extract features for ML fallback
        features = extract_basic_url_features(url)
        
        # Perform hybrid scanning
        scan_results = hybrid_scan_url(url, features)
        
        # Prepare response
        result = {
            'url': url_input,
            'is_phishing': scan_results['final_verdict'],
            'confidence': scan_results['confidence'],
            'scan_method': scan_results['scan_method'],
            'trusted_subdomain': is_trusted,
            'subdomain_provider': provider
        }
        
        # Add method-specific details
        if scan_results['scan_method'] == 'google_safe_browsing':
            result['threat_types'] = scan_results.get('threat_types', [])
            result['special_message'] = f"⚠️ Confirmed threat by Google Safe Browsing: {', '.join(result['threat_types'])}"
        elif scan_results['scan_method'] == 'ml_model':
            result['probability'] = scan_results.get('probability', 0)
            result['model_used'] = 'ensemble' if 'ensemble' in scan_results.get('ml_prediction', {}) else 'original'
            if scan_results['final_verdict']:
                result['special_message'] = "⚠️ ML model detected phishing patterns"
            else:
                result['special_message'] = "✅ ML model analysis shows no phishing patterns"
        elif scan_results['scan_method'] == 'heuristic':
            result['special_message'] = "⚠️ Heuristic analysis detected suspicious patterns"
        else:
            result['special_message'] = "⚠️ Using basic heuristic analysis"
        
        # Add threat intelligence if available
        in_threat_feed = any(url in ti_url for ti_url in threat_intelligence.keys())
        if in_threat_feed:
            threat_sources = []
            for ti_url, ti_data in threat_intelligence.items():
                if url in ti_url:
                    threat_sources.append(ti_data.get('source', 'unknown'))
            result['in_threat_feed'] = True
            result['threat_sources'] = threat_sources
            if 'special_message' not in result:
                result['special_message'] = f"⚠️ Also found in threat intelligence: {', '.join(threat_sources)}"
        
        # Add Google Safe Browsing status
        if scan_results['google_safe_browsing']:
            google_result = scan_results['google_safe_browsing']
            result['google_safe_browsing_checked'] = True
            result['google_safe_browsing_success'] = google_result.get('success', False)
            if not google_result.get('success'):
                result['google_safe_browsing_error'] = google_result.get('error', 'Unknown error')
        
        return jsonify(result)
    
    except Exception as e:
        return jsonify({'error': f'Error processing URL: {str(e)}'}), 500

@app.route('/api/scan', methods=['GET'])
def api_scan():
    """API endpoint for external use"""
    url_input = request.args.get('url', '').strip()
    
    if not url_input:
        return jsonify({'error': 'URL parameter is required'}), 400
    
    if not models_loaded:
        return jsonify({'error': 'Service unavailable'}), 503
    
    try:
        # Add protocol if missing for validation
        test_url = url_input
        if not url_input.startswith(('http://', 'https://')):
            test_url = 'https://' + url_input
        
        # Validate URL
        if not is_valid_url(test_url):
            return jsonify({'error': 'Invalid URL format'}), 400
        
        url = test_url
        
        # Check if trusted subdomain
        is_trusted, provider = is_trusted_subdomain(url)
        
        features = extract_basic_url_features(url)
        
        # Perform hybrid scanning
        scan_results = hybrid_scan_url(url, features)
        
        # Threat intelligence check
        in_threat_feed = any(url in ti_url for ti_url in threat_intelligence.keys())
        threat_sources = []
        if in_threat_feed:
            for ti_url, ti_data in threat_intelligence.items():
                if url in ti_url:
                    threat_sources.append(ti_data.get('source', 'unknown'))
        
        response = {
            'url': url_input,
            'phishing': scan_results['final_verdict'],
            'confidence': scan_results['confidence'],
            'scan_method': scan_results['scan_method'],
            'safe': not scan_results['final_verdict'],
            'in_threat_feed': in_threat_feed,
            'trusted_subdomain': is_trusted
        }
        
        # Add probability for ML results
        if scan_results['scan_method'] == 'ml_model':
            response['probability'] = scan_results.get('probability', 0)
        
        # Add threat types for Google results
        if scan_results['scan_method'] == 'google_safe_browsing':
            response['threat_types'] = scan_results.get('threat_types', [])
        
        if is_trusted:
            response['trusted_platform'] = provider
        
        return jsonify(response)
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
