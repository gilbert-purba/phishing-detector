from flask import Flask, render_template, request, jsonify
import joblib
import json
import os
import datetime
import requests
from bs4 import BeautifulSoup
from feature_extractor import extract_features, get_feature_names
from feature_extractor import extract_features, get_feature_names, detect_content_type
GOOGLE_SB_API_KEY = "AIzaSyDiaqDgYu-42WhfCDRsKTSCp7cVF7Aka6E"
GOOGLE_SB_URL = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SB_API_KEY}"

app = Flask(__name__)

# ── Load Model ───────────────────────────────────────────────────
MODEL_DIR = 'model'
rf_model = joblib.load(f'{MODEL_DIR}/rf_compressed.pkl')
le = joblib.load(f'{MODEL_DIR}/label_encoder.pkl')

with open(f'{MODEL_DIR}/model_info.json') as f:
    model_info = json.load(f)

FEATURE_NAMES = get_feature_names()

# ── File penyimpanan data ────────────────────────────────────────
HISTORY_FILE = 'data/history.json'
REPORTS_FILE = 'data/community_reports.json'
KEYWORDS_FILE = 'data/detected_keywords.json' 

def load_json(filepath):
    if os.path.exists(filepath):
        with open(filepath, 'r') as f:
            return json.load(f)
    return []

def save_json(filepath, data):
    with open(filepath, 'w') as f:
        json.dump(data, f, indent=2)

def save_keywords(new_keywords, url):
    """Simpan kata kunci yang ditemukan ke database."""
    data = load_json(KEYWORDS_FILE)
    if not isinstance(data, dict):
        data = {'keywords': [], 'summary': {}}

    timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    for kw in new_keywords:
        # Cek apakah kata kunci sudah ada
        existing = next((k for k in data['keywords'] if k['keyword'] == kw['keyword']), None)
        if existing:
            existing['count'] += 1
            existing['last_seen'] = timestamp
            existing['urls'].append(url)
            existing['urls'] = existing['urls'][-10:]  # Simpan max 10 URL terakhir
        else:
            data['keywords'].append({
                'keyword': kw['keyword'],
                'type': kw['type'],
                'count': 1,
                'first_seen': timestamp,
                'last_seen': timestamp,
                'urls': [url]
            })

    # Update summary per kategori
    data['summary'] = {}
    for kw in data['keywords']:
        t = kw['type']
        if t not in data['summary']:
            data['summary'][t] = 0
        data['summary'][t] += kw['count']

    # Urutkan berdasarkan count terbanyak
    data['keywords'] = sorted(data['keywords'], key=lambda x: x['count'], reverse=True)

    save_json(KEYWORDS_FILE, data)

# ── Helper: Prediksi URL ─────────────────────────────────────────
def predict_url(url):

# ── Whitelist domain terpercaya ──────────────────────────
    trusted_domains = [
        # Universitas Indonesia
        'ui.ac.id',
        # USU
        'usu.ac.id',
        # Domain akademik Indonesia
        '.ac.id', '.sch.id', '.go.id', '.mil.id',
        # Pemerintah & institusi resmi
        '.gov', '.edu', '.gov.id',
        # Platform besar terpercaya
        'google.com', 'youtube.com', 'facebook.com',
        'instagram.com', 'twitter.com', 'x.com',
        'microsoft.com', 'apple.com', 'amazon.com',
        'wikipedia.org', 'github.com', 'linkedin.com',
        # Media nasional terpercaya
        'detik.com', 'kompas.com', 'tribunnews.com',
        'liputan6.com', 'cnnindonesia.com', 'tempo.co',
        'antaranews.com', 'republika.co.id', 'okezone.com',
        # E-commerce Indonesia
        'tokopedia.com', 'shopee.co.id', 'bukalapak.com',
        'lazada.co.id', 'blibli.com', 'traveloka.com',
        # Perbankan Indonesia
        'bca.co.id', 'mandiri.co.id', 'bni.co.id',
        'bri.co.id', 'btn.co.id', 'cimbniaga.co.id',
    ]

    # Cek apakah URL masuk whitelist
    url_lower_check = url.lower()
    for trusted in trusted_domains:
        if trusted in url_lower_check:
            # Tetap jalankan deteksi konten judi/dewasa
            content_warning = detect_content_type(url)
            return {
                'label': 'aman',
                'confidence': 99.0,
                'content_warning': content_warning,
                'warning_type': content_warning,
                'found_keywords': [],
                'is_whitelisted': True,
                'features': {},
                'top_features': []
            }

    features = extract_features(url)
    feature_values = [features[name] for name in FEATURE_NAMES]

    pred_encoded = rf_model.predict([feature_values])[0]
    pred_proba = rf_model.predict_proba([feature_values])[0]

    label = le.inverse_transform([pred_encoded])[0]
    confidence = float(max(pred_proba)) * 100

    # ── Deteksi konten & simpan kata kunci yang ditemukan ────
    content_warning = detect_content_type(url)
    url_lower = url.lower()

    # Daftar semua kata kunci
    gambling_words = [
        'bet', 'casino', 'poker', 'slot', 'togel', 'toto',
        'judi', 'gambling', 'lottery', 'jackpot', 'sportsbook',
        'taruhan', 'bandar', '4d', '3d', '2d', 'roulette',
        'pragmatic', 'pg-soft', 'habanero', 'spadegaming',
        'maxwin', 'gacor', 'scatter', 'zeus', 'mahjong',
        'olympus', 'bonanza', 'slot88', 'slot777', 'slot138'
    ]
    adult_words = [
        'porn', 'xxx', 'sex', 'adult', 'nude', 'naked',
        'bokep', 'erotic', 'hentai', 'onlyfans', 'escort',
        'xvideos', 'xnxx', 'pornhub', 'redtube', 'youporn',
        'brazzers', 'webcam', 'strip', 'nsfw', 'mature'
    ]
    phishing_words = [
        'login', 'signin', 'verify', 'secure', 'account',
        'update', 'confirm', 'banking', 'password', 'credential',
        'paypal', 'ebay', 'amazon', 'apple', 'microsoft'
    ]
    malware_words = [
        'malware', 'virus', 'trojan', 'ransomware', 'exploit',
        'payload', 'shell', 'inject', 'hack', 'crack',
        'keygen', 'patch', 'bypass', 'cheat', 'bot'
    ]

    # Temukan kata kunci yang cocok
    found_keywords = []
    for word in gambling_words:
        if word in url_lower:
            found_keywords.append({'keyword': word, 'type': 'judi'})
    for word in adult_words:
        if word in url_lower:
            found_keywords.append({'keyword': word, 'type': 'dewasa'})
    for word in phishing_words:
        if word in url_lower:
            found_keywords.append({'keyword': word, 'type': 'phishing'})
    if label in ['berbahaya', 'phishing']:
        for word in malware_words:
            if word in url_lower:
                found_keywords.append({'keyword': word, 'type': 'berbahaya'})

    # Simpan kata kunci ke database
    if found_keywords:
        save_keywords(found_keywords, url)

    # Feature importance
    importances = rf_model.feature_importances_
    feature_importance = sorted(
        zip(FEATURE_NAMES, feature_values, importances),
        key=lambda x: x[2], reverse=True
    )[:5]

    return {
        'label': label,
        'confidence': round(confidence, 2),
        'content_warning': content_warning,
        'warning_type': content_warning,
        'found_keywords': found_keywords,
        'features': features,
        'top_features': [
            {'name': f[0], 'value': f[1], 'importance': round(f[2]*100, 2)}
            for f in feature_importance
        ]
    }
# ── Helper: Pratinjau Konten ─────────────────────────────────────
def get_preview(url):
    """Pratinjau konten dengan multiple fallback methods"""
    
    # Berbagai User-Agent untuk menghindari pemblokiran bot
    user_agents = [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
        'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uagent.php)',
        'Twitterbot/1.0',
    ]
    
    result = {
        'title': '',
        'description': '',
        'text_preview': '',
        'screenshot': '',
        'accessible': False,
        'method_used': ''
    }
    
    # ── METHOD 1: Open Graph / Meta tags ────────────────────────
    for ua in user_agents:
        try:
            headers = {
                'User-Agent': ua,
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7',
                'Accept-Encoding': 'gzip, deflate',
                'Connection': 'keep-alive',
                'Upgrade-Insecure-Requests': '1',
            }
            resp = requests.get(
                url, timeout=8, headers=headers,
                verify=False, allow_redirects=True
            )
            
            if resp.status_code == 200:
                soup = BeautifulSoup(resp.text, 'html.parser')
                
                # Ambil judul - prioritas: og:title > title tag
                og_title = soup.find('meta', property='og:title')
                title = og_title['content'] if og_title else (
                    soup.title.string if soup.title else ''
                )
                
                # Ambil deskripsi - prioritas: og:description > meta description
                og_desc = soup.find('meta', property='og:description')
                meta_desc = soup.find('meta', attrs={'name': 'description'})
                description = (
                    og_desc['content'] if og_desc else
                    meta_desc['content'] if meta_desc else ''
                )
                
                # Ambil gambar dari og:image
                og_image = soup.find('meta', property='og:image')
                og_image_url = og_image['content'] if og_image else ''
                
                # Ambil teks dari paragraf
                paragraphs = soup.find_all(['p', 'h1', 'h2', 'h3', 'article'])
                text = ' '.join([
                    p.get_text(strip=True) for p in paragraphs
                    if len(p.get_text(strip=True)) > 30
                ])[:400]
                
                if title or description or text:
                    result.update({
                        'title': str(title).strip()[:150] if title else 'Tidak ada judul',
                        'description': str(description).strip()[:300] if description else '',
                        'text_preview': text,
                        'og_image': og_image_url[:500] if og_image_url else '',
                        'accessible': True,
                        'method_used': 'direct'
                    })
                    break
                    
        except requests.exceptions.SSLError:
            # Coba tanpa verifikasi SSL
            try:
                resp = requests.get(url, timeout=8, headers=headers, verify=False)
                soup = BeautifulSoup(resp.text, 'html.parser')
                title = soup.title.string if soup.title else ''
                if title:
                    result.update({
                        'title': str(title).strip()[:150],
                        'description': 'SSL tidak terverifikasi',
                        'accessible': True,
                        'method_used': 'ssl_bypass'
                    })
                    break
            except:
                continue
        except Exception:
            continue
    
    # ── METHOD 2: LinkPreview API (gratis, no key needed) ────────
    if not result['accessible']:
        try:
            api_url = f"https://api.linkpreview.net/?q={url}"
            resp = requests.get(api_url, timeout=5)
            if resp.status_code == 200:
                data = resp.json()
                if data.get('title') or data.get('description'):
                    result.update({
                        'title': data.get('title', 'Tidak ada judul')[:150],
                        'description': data.get('description', '')[:300],
                        'og_image': data.get('image', '')[:500],
                        'accessible': True,
                        'method_used': 'linkpreview_api'
                    })
        except:
            pass
    
    # ── METHOD 3: Microlink API (gratis, no key) ─────────────────
    if not result['accessible']:
        try:
            api_url = f"https://api.microlink.io/?url={url}&screenshot=false&meta=true"
            resp = requests.get(api_url, timeout=8)
            if resp.status_code == 200:
                data = resp.json()
                if data.get('status') == 'success':
                    meta = data.get('data', {})
                    result.update({
                        'title': meta.get('title', 'Tidak ada judul')[:150],
                        'description': meta.get('description', '')[:300],
                        'og_image': meta.get('image', {}).get('url', '')[:500] if meta.get('image') else '',
                        'accessible': True,
                        'method_used': 'microlink_api'
                    })
        except:
            pass
    
    # ── METHOD 4: Screenshot API ─────────────────────────────────
    # Selalu coba ambil screenshot via API gratis
    screenshot_apis = [
        f"https://image.thum.io/get/width/800/crop/600/{url}",
        f"https://api.screenshotone.com/take?url={url}&viewport_width=1280&viewport_height=720&format=jpg",
    ]
    result['screenshot'] = screenshot_apis[0]  # thum.io tidak perlu API key
    
    # ── Fallback jika semua method gagal ─────────────────────────
    if not result['accessible']:
        # Coba ambil minimal info dari URL saja
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            domain = parsed.netloc
            result.update({
                'title': f'Halaman dari {domain}',
                'description': f'Tidak dapat mengambil konten dari {url}. Situs mungkin memblokir akses otomatis.',
                'accessible': False,
                'method_used': 'url_parse_only'
            })
        except:
            result.update({
                'title': 'Tidak dapat diakses',
                'description': 'Halaman tidak dapat dimuat untuk pratinjau.',
                'accessible': False,
                'method_used': 'failed'
            })
    
    return result

# ── ROUTES ───────────────────────────────────────────────────────

@app.route('/')
def index():
    history = load_json(HISTORY_FILE)
    total = len(history)
    phishing_count = sum(1 for h in history if h['label'] == 'phishing')
    berbahaya_count = sum(1 for h in history if h['label'] == 'berbahaya')
    aman_count = sum(1 for h in history if h['label'] == 'aman')
    return render_template('index.html',
        total=total,
        phishing=phishing_count,
        berbahaya=berbahaya_count,
        aman=aman_count
    )



def check_google_safe_browsing(url):
    """Cek URL ke Google Safe Browsing API"""
    payload = {
        "client": {
            "clientId": "safeurl-ta",
            "clientVersion": "1.0.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    try:
        resp = requests.post(GOOGLE_SB_URL, json=payload, timeout=5)
        data = resp.json()
        if "matches" in data and len(data["matches"]) > 0:
            threat = data["matches"][0]["threatType"]
            return {"is_dangerous": True, "threat_type": threat}
        return {"is_dangerous": False, "threat_type": None}
    except Exception as e:
        return {"is_dangerous": False, "threat_type": None, "error": str(e)}




@app.route('/predict', methods=['POST'])
def predict():
    data = request.get_json()
    url = data.get('url', '').strip()

    if not url:
        return jsonify({'error': 'URL tidak boleh kosong'}), 400

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        result = predict_url(url)

        # Cek juga ke Google Safe Browsing
        gsb = check_google_safe_browsing(url)
        result['google_safe_browsing'] = gsb

        # Jika Google konfirmasi berbahaya, override confidence
        if gsb['is_dangerous']:
            result['label'] = 'berbahaya'
            result['gsb_confirmed'] = True
            result['gsb_threat'] = gsb['threat_type']
        else:
            result['gsb_confirmed'] = False

        # Simpan ke history
        history = load_json(HISTORY_FILE)
        history.insert(0, {
            'url': url,
            'label': result['label'],
            'confidence': result['confidence'],
            'gsb_confirmed': result.get('gsb_confirmed', False),
            'timestamp': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        })
        history = history[:1000]
        save_json(HISTORY_FILE, history)

        return jsonify({'success': True, 'result': result, 'url': url})

    except Exception as e:
        return jsonify({'error': str(e)}), 500
@app.route('/preview', methods=['POST'])
def preview():
    data = request.get_json()
    url = data.get('url', '').strip()
    preview_data = get_preview(url)
    return jsonify(preview_data)

@app.route('/result')
def result():
    return render_template('result.html')

@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')

@app.route('/blocked')
def blocked():
    return render_template('blocked.html')

@app.route('/report', methods=['POST'])



@app.route('/report', methods=['POST'])
def report():
    data = request.get_json()
    url = data.get('url', '')
    category = data.get('category', '')

    # Cek ke Google Safe Browsing
    gsb_result = check_google_safe_browsing(url)

    reports = load_json(REPORTS_FILE)
    reports.insert(0, {
        'url': url,
        'category': category,
        'google_safe_browsing': gsb_result,
        'timestamp': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    })
    reports = reports[:500]
    save_json(REPORTS_FILE, reports)

    # Buat pesan respons
    if gsb_result['is_dangerous']:
        msg = f"✅ Laporan dikirim! Google mengkonfirmasi URL ini berbahaya: {gsb_result['threat_type']}"
    else:
        msg = "✅ Laporan dikirim ke komunitas! Google Safe Browsing tidak mendeteksi ancaman diketahui."

    return jsonify({
        'success': True,
        'message': msg,
        'google_confirmation': gsb_result
    })

@app.route('/api/stats')
def stats():
    history = load_json(HISTORY_FILE)
    reports = load_json(REPORTS_FILE)
    
    labels = {'aman': 0, 'phishing': 0, 'berbahaya': 0}
    for h in history:
        if h['label'] in labels:
            labels[h['label']] += 1
    
    # Tren 7 hari terakhir
    today = datetime.date.today()
    trend = []
    for i in range(6, -1, -1):
        day = today - datetime.timedelta(days=i)
        day_str = day.strftime('%Y-%m-%d')
        count = sum(1 for h in history if h['timestamp'].startswith(day_str))
        trend.append({'date': day.strftime('%d/%m'), 'count': count})
    
    return jsonify({
        'labels': labels,
        'trend': trend,
        'total': len(history),
        'recent': history[:10],
        'reports': reports[:5]
    })

@app.route('/history')
def history_page():
    history = load_json(HISTORY_FILE)
    return render_template('history.html', history=history[:50])

@app.route('/api/keywords')
def get_keywords():
    """Endpoint untuk data kata kunci di dashboard."""
    data = load_json(KEYWORDS_FILE)
    if not isinstance(data, dict):
        data = {'keywords': [], 'summary': {}}
    
    # Ambil top 20 kata kunci
    top_keywords = data.get('keywords', [])[:20]
    summary = data.get('summary', {})
    
    return jsonify({
        'keywords': top_keywords,
        'summary': summary,
        'total_unique': len(data.get('keywords', []))
    })

@app.route('/api/keywords/delete', methods=['POST'])
def delete_keyword():
    """Hapus kata kunci dari database."""
    kw_data = request.get_json()
    keyword = kw_data.get('keyword', '')
    
    data = load_json(KEYWORDS_FILE)
    if isinstance(data, dict):
        data['keywords'] = [k for k in data['keywords'] if k['keyword'] != keyword]
        save_json(KEYWORDS_FILE, data)
    
    return jsonify({'success': True})

if __name__ == '__main__':
    if not os.path.exists(KEYWORDS_FILE):
        save_json(KEYWORDS_FILE, {'keywords': [], 'summary': {}})
    # Buat file data jika belum ada
    os.makedirs('data', exist_ok=True)
    if not os.path.exists(HISTORY_FILE):
        save_json(HISTORY_FILE, [])
    if not os.path.exists(REPORTS_FILE):
        save_json(REPORTS_FILE, [])
    
    app.run(debug=True, port=5000)