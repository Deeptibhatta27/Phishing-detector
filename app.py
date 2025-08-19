# app.py
from flask import Flask, request, render_template, jsonify
from phishing_detector import PhishingDetector, ClassificationLevel
import traceback

app = Flask(__name__)
detector = PhishingDetector()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/check', methods=['POST'])
def check_url():
    try:
        data = request.get_json()
        if not data or 'url' not in data:
            return jsonify({
                'error': 'No URL provided'
            }), 400
        
        url = data['url'].strip()
        if not url:
            return jsonify({
                'error': 'Empty URL provided'
            }), 400
        
        # Run detection
        result = detector.classify(url)
        
        # Convert enum to string for JSON serialization
        classification_name = result.classification.value.replace('_', ' ').title()
        
        # Determine if it's phishing for backward compatibility
        is_phishing = result.classification in [
            ClassificationLevel.LIKELY_PHISHING, 
            ClassificationLevel.CONFIRMED_PHISHING
        ]
        
        # Determine result class for styling
        result_class = {
            ClassificationLevel.CONFIRMED_LEGITIMATE: 'legitimate',
            ClassificationLevel.SAFE: 'safe',
            ClassificationLevel.SUSPICIOUS: 'suspicious',
            ClassificationLevel.LIKELY_PHISHING: 'phishing',
            ClassificationLevel.CONFIRMED_PHISHING: 'phishing'
        }.get(result.classification, 'unknown')
        
        return jsonify({
            'url': url,
            'classification': classification_name,
            'is_phishing': is_phishing,
            'confidence': round(result.confidence, 2),
            'score': round(result.score, 2),
            'reasons': result.reasons,
            'evidence': result.evidence,
            'result_class': result_class
        })
        
    except Exception as e:
        print(f"Error processing URL: {str(e)}")
        print(traceback.format_exc())
        return jsonify({
            'error': f'Server error: {str(e)}'
        }), 500

if __name__ == '__main__':
    app.run(debug=True, port=5000)