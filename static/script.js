document.addEventListener('DOMContentLoaded', function() {
    const urlInput = document.getElementById('urlInput');
    const scanBtn = document.getElementById('scanBtn');
    const loading = document.getElementById('loading');
    const result = document.getElementById('result');

    scanBtn.addEventListener('click', scanUrl);
    urlInput.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            scanUrl();
        }
    });

    // Enhanced URL validation function
    function isValidURL(input) {
        try {
            // Add protocol if missing for validation
            const url = input.includes('://') ? input : `https://${input}`;
            const urlObj = new URL(url);
            
            // Basic checks
            return urlObj.hostname.includes('.') && 
                   urlObj.hostname.length > 3 &&
                   !urlObj.hostname.includes(' ') &&
                   /^[a-zA-Z0-9.-]+$/.test(urlObj.hostname);
        } catch {
            return false;
        }
    }

    function scanUrl() {
        const url = urlInput.value.trim();
        
        if (!url) {
            showResult('error', 'Input Required', 'Please enter a URL to scan');
            return;
        }

        // Enhanced client-side validation
        if (!isValidURL(url)) {
            showResult('error', 'Invalid Input', 'Please enter a valid website address (e.g., example.com or https://example.com)');
            return;
        }

        // Show loading, hide result
        loading.classList.remove('hidden');
        result.classList.add('hidden');
        scanBtn.disabled = true;

        // Add timeout for slow responses (15 seconds)
        const timeout = 15000;
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), timeout);

        fetch('/scan', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ url: url }),
            signal: controller.signal
        })
        .then(response => {
            clearTimeout(timeoutId);
            if (!response.ok) {
                return response.json().then(err => { 
                    throw new Error(err.error || `Server error: ${response.status}`); 
                });
            }
            return response.json();
        })
        .then(data => {
            loading.classList.add('hidden');
            scanBtn.disabled = false;

            if (data.error) {
                showResult('error', 'Error', data.error);
                return;
            }

            // FIX: Handle NaN% probability and undefined model
            const probability = data.probability ? (data.probability * 100).toFixed(1) : "N/A";
            const modelUsed = data.model_used || data.scan_method || 'unknown';
            
            // Enhanced data object with fallbacks
            const enhancedData = {
                ...data,
                probability: probability,
                model_used: modelUsed,
                confidence: data.confidence || 'Unknown',
                threat_types: data.threat_types || []
            };

            // Handle different result types
            if (data.trusted_subdomain) {
                showTrustedSubdomainResult(enhancedData);
            } else if (data.scan_method === 'google_safe_browsing' || data.scan_method === 'google_web_risk') {
                showGoogleThreatResult(enhancedData);
            } else {
                showNormalResult(enhancedData);
            }
        })
        .catch(error => {
            clearTimeout(timeoutId);
            loading.classList.add('hidden');
            scanBtn.disabled = false;
            
            if (error.name === 'AbortError') {
                showResult('error', 'Timeout', 'Scan took too long. Please try again.');
            } else {
                console.error('Scan error:', error);
                showResult('error', 'Error', error.message || 'Failed to scan URL. Please check your connection and try again.');
            }
        });
    }

    function showNormalResult(data) {
        const status = data.is_phishing ? 'phishing' : 'safe';
        const statusText = data.is_phishing ? '🚨 PHISHING WEBSITE DETECTED' : '✅ SAFE WEBSITE';
        const message = data.is_phishing 
            ? `This website appears to be phishing.`
            : `This website appears to be safe.`;
        
        // FIX: Use the enhanced probability that handles NaN
        const confidence = `Confidence: ${data.confidence} (${data.probability}%)`;

        showResult(status, statusText, message, confidence);
    }

    function showTrustedSubdomainResult(data) {
        const status = data.is_phishing ? 'warning' : 'safe';
        const statusText = data.is_phishing ? '⚠️ CAUTION ADVISED' : '✅ TRUSTED PLATFORM';
        
        let message = `This website uses ${data.subdomain_provider} service. `;
        message += data.is_phishing 
            ? `While the platform is trusted, this specific site shows suspicious characteristics.`
            : `The platform is trusted.`;
        
        // FIX: Use the enhanced probability that handles NaN
        const confidence = `Confidence: ${data.confidence} (${data.probability}%)`;

        showResult(status, statusText, message, confidence);
    }

    function showGoogleThreatResult(data) {
        const status = 'phishing';
        const statusText = '🚨 CONFIRMED THREAT DETECTED';
        
        const threatTypes = data.threat_types.join(', ').replace(/_/g, ' ').toLowerCase();
        const message = `Google Safe Browsing has flagged this site as: ${threatTypes}`;
        const confidence = `Confidence: Very High (Google Verified)`;

        showResult(status, statusText, message, confidence);
    }

    function showResult(type, title, message, confidence = '') {
        result.className = 'result ' + type;
        result.innerHTML = `
            <div class="result-title">${title}</div>
            <div class="result-message">${message}</div>
            ${confidence ? `<div class="confidence">${confidence}</div>` : ''}
        `;
        result.classList.remove('hidden');
        
        // Smooth scroll to result
        result.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    // Focus on input when page loads
    urlInput.focus();
});