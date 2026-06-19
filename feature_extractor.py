import re
import urllib.parse
import tldextract

def extract_features(url):
    features = {}

    # ── 1. Panjang URL ──────────────────────────────────────
    features['url_length'] = len(url)

    # ── 2. Panjang domain ───────────────────────────────────
    extracted = tldextract.extract(url)
    domain = extracted.domain
    suffix = extracted.suffix
    subdomain = extracted.subdomain
    features['domain_length'] = len(domain)

    # ── 3. Jumlah subdomain ─────────────────────────────────
    features['subdomain_count'] = len(subdomain.split('.')) if subdomain else 0

    # ── 4. Keberadaan HTTPS ─────────────────────────────────
    features['has_https'] = 1 if url.startswith('https') else 0

    # ── 5. Keberadaan simbol @ ──────────────────────────────
    features['has_at_symbol'] = 1 if '@' in url else 0

    # ── 6. Keberadaan double slash setelah protokol ─────────
    features['has_double_slash'] = 1 if '//' in url[7:] else 0

    # ── 7. Keberadaan tanda hubung di domain ────────────────
    features['has_hyphen'] = 1 if '-' in domain else 0

    # ── 8. Jumlah titik dalam URL ───────────────────────────
    features['dot_count'] = url.count('.')

    # ── 9. Jumlah tanda hubung dalam URL ────────────────────
    features['hyphen_count'] = url.count('-')

    # ── 10. Jumlah garis miring ─────────────────────────────
    features['slash_count'] = url.count('/')

    # ── 11. Apakah domain berupa IP ─────────────────────────
    ip_pattern = re.compile(r'(\d{1,3}\.){3}\d{1,3}')
    features['is_ip'] = 1 if ip_pattern.search(url) else 0

    # ── 12. Jumlah digit dalam URL ──────────────────────────
    features['digit_count'] = sum(c.isdigit() for c in url)

    # ── 13. Rasio digit terhadap panjang URL ────────────────
    features['digit_ratio'] = features['digit_count'] / len(url) if len(url) > 0 else 0

    # ── 14. Jumlah huruf dalam URL ──────────────────────────
    features['letter_count'] = sum(c.isalpha() for c in url)

    # ── 15. Keberadaan kata mencurigakan ────────────────────
    suspicious_words = [
        'login', 'signin', 'verify', 'secure', 'account',
        'update', 'confirm', 'banking', 'password', 'credential',
        'paypal', 'ebay', 'amazon', 'apple', 'microsoft'
    ]
    features['has_suspicious_word'] = 1 if any(
        word in url.lower() for word in suspicious_words
    ) else 0

    # ── 16. Panjang path ────────────────────────────────────
    try:
        parsed = urllib.parse.urlparse(url)
        features['path_length'] = len(parsed.path)
        features['query_length'] = len(parsed.query)
        features['has_query'] = 1 if parsed.query else 0
    except:
        features['path_length'] = 0
        features['query_length'] = 0
        features['has_query'] = 0

    # ── 17. Keberadaan port khusus ──────────────────────────
    try:
        port = urllib.parse.urlparse(url).port
        features['has_port'] = 1 if port and port not in [80, 443] else 0
    except:
        features['has_port'] = 0

    # ── 18. Panjang TLD ─────────────────────────────────────
    features['tld_length'] = len(suffix)

    # ── 19. Jumlah parameter query ──────────────────────────
    try:
        query_params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        features['query_param_count'] = len(query_params)
    except:
        features['query_param_count'] = 0

    # ── 20. Rasio huruf terhadap panjang URL ────────────────
    features['letter_ratio'] = features['letter_count'] / len(url) if len(url) > 0 else 0

    return features


def get_feature_names():
    """Kembalikan daftar nama fitur sesuai urutan."""
    return [
        'url_length', 'domain_length', 'subdomain_count',
        'has_https', 'has_at_symbol', 'has_double_slash',
        'has_hyphen', 'dot_count', 'hyphen_count', 'slash_count',
        'is_ip', 'digit_count', 'digit_ratio', 'letter_count',
        'has_suspicious_word', 'path_length', 'query_length',
        'has_query', 'has_port', 'tld_length', 'query_param_count',
        'letter_ratio'
    ]


def detect_content_type(url):
    """Deteksi jenis konten dari URL secara terpisah dari model ML."""
    url_lower = url.lower()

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

    if any(word in url_lower for word in gambling_words):
        return 'judi'
    elif any(word in url_lower for word in adult_words):
        return 'dewasa'
    return None


if __name__ == '__main__':
    test_urls = [
        'https://www.google.com',
        'https://slot88.com',
        'http://poker123.net',
        'http://xvideos.com',
    ]
    for url in test_urls:
        f = extract_features(url)
        ct = detect_content_type(url)
        print(f"URL: {url}")
        print(f"  content_type: {ct}")