import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.preprocessing import LabelEncoder
import xgboost as xgb
import joblib
import os
import sys
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from feature_extractor import extract_features, get_feature_names

print("=" * 60)
print("SISTEM DETEKSI URL BERBAHAYA")
print("Random Forest vs XGBoost")
print("=" * 60)

# ── STEP 1: LOAD & GABUNGKAN DATASET ────────────────────────────
print("\n[1/6] Memuat dan menggabungkan dataset...")

# Dataset 1: malicious_phish.csv (kolom: url, type)
df1 = pd.read_csv('data/malicious_phish.csv')
df1.columns = df1.columns.str.strip()
df1 = df1[['url', 'type']].rename(columns={'type': 'label'})
print(f"    Dataset 1: {len(df1):,} baris | Kategori: {df1['label'].unique()}")

# Dataset 2: new_data_urls.csv (kolom: url, status)
df2 = pd.read_csv('data/new_data_urls.csv')
df2.columns = df2.columns.str.strip()
df2 = df2[['url', 'status']].rename(columns={'status': 'label'})
print(f"    Dataset 2: {len(df2):,} baris | Kategori: {df2['label'].unique()}")

# Gabungkan
df = pd.concat([df1, df2], ignore_index=True)
print(f"    Total gabungan: {len(df):,} baris")

# ── STEP 2: STANDARDISASI LABEL ─────────────────────────────────
print("\n[2/6] Standardisasi label kategori...")

# Mapping semua label ke 4 kategori standar
label_map = {
    # Aman
    'benign': 'aman',
    'legitimate': 'aman',
    'good': 'aman',
    '0': 'aman',
    0: 'aman',

    # Phishing
    'phishing': 'phishing',
    'phishy': 'phishing',
    'bad': 'phishing',
    '1': 'phishing',
    1: 'phishing',

    # Malware/Berbahaya
    'malware': 'berbahaya',
    'malicious': 'berbahaya',
    'defacement': 'berbahaya',
    'spam': 'berbahaya',
}

df['label'] = df['label'].astype(str).str.strip().str.lower().map(label_map)
df = df.dropna(subset=['label'])
df = df.dropna(subset=['url'])
df = df.drop_duplicates(subset=['url'])

print(f"    Distribusi label:")
for label, count in df['label'].value_counts().items():
    print(f"        {label}: {count:,}")
print(f"    Total setelah cleaning: {len(df):,} baris")

# ── STEP 3: EKSTRAKSI FITUR ──────────────────────────────────────
print("\n[3/6] Mengekstraksi fitur URL...")
print("    (Proses ini membutuhkan beberapa menit...)")

def safe_extract(url):
    try:
        return extract_features(str(url))
    except:
        return None

features_list = []
labels_list = []
failed = 0
total = len(df)

for i, (_, row) in enumerate(df.iterrows()):
    if i % 50000 == 0:
        print(f"    Progress: {i:,}/{total:,} ({i/total*100:.1f}%)")
    
    f = safe_extract(row['url'])
    if f is not None:
        features_list.append(list(f.values()))
        labels_list.append(row['label'])
    else:
        failed += 1

print(f"    Selesai! Berhasil: {len(features_list):,} | Gagal: {failed:,}")

# Buat DataFrame fitur
feature_names = get_feature_names()
X = pd.DataFrame(features_list, columns=feature_names)
y = pd.Series(labels_list)

# Encode label ke angka
le = LabelEncoder()
y_encoded = le.fit_transform(y)
print(f"    Kelas: {list(le.classes_)}")

# Simpan label encoder
joblib.dump(le, 'model/label_encoder.pkl')

# ── STEP 4: SPLIT DATA ───────────────────────────────────────────
print("\n[4/6] Membagi data latih dan uji (80:20)...")
X_train, X_test, y_train, y_test = train_test_split(
    X, y_encoded, test_size=0.2,
    random_state=42, stratify=y_encoded
)
print(f"    Data latih: {len(X_train):,}")
print(f"    Data uji  : {len(X_test):,}")

# ── STEP 5: LATIH RANDOM FOREST ─────────────────────────────────
print("\n[5/6] Melatih model Random Forest...")
rf = RandomForestClassifier(
    n_estimators=200,
    max_depth=None,
    min_samples_split=2,
    random_state=42,
    n_jobs=-1,
    verbose=1
)
rf.fit(X_train, y_train)

y_pred_rf = rf.predict(X_test)
acc_rf = accuracy_score(y_test, y_pred_rf)
print(f"\n    ✅ Random Forest Accuracy: {acc_rf*100:.2f}%")
print("\n    Classification Report:")
print(classification_report(y_test, y_pred_rf, target_names=le.classes_))

# Simpan model RF
joblib.dump(rf, 'model/random_forest.pkl')
print("    Model Random Forest disimpan ke model/random_forest.pkl")

# ── STEP 6: LATIH XGBOOST ───────────────────────────────────────
print("\n[6/6] Melatih model XGBoost...")
xgb_model = xgb.XGBClassifier(
    n_estimators=200,
    max_depth=6,
    learning_rate=0.1,
    subsample=0.8,
    colsample_bytree=0.8,
    reg_lambda=1.0,
    random_state=42,
    n_jobs=-1,
    verbosity=1,
    use_label_encoder=False,
    eval_metric='mlogloss'
)
xgb_model.fit(X_train, y_train)

y_pred_xgb = xgb_model.predict(X_test)
acc_xgb = accuracy_score(y_test, y_pred_xgb)
print(f"\n    ✅ XGBoost Accuracy: {acc_xgb*100:.2f}%")
print("\n    Classification Report:")
print(classification_report(y_test, y_pred_xgb, target_names=le.classes_))

# Simpan model XGBoost
joblib.dump(xgb_model, 'model/xgboost.pkl')
print("    Model XGBoost disimpan ke model/xgboost.pkl")

# ── HASIL AKHIR ──────────────────────────────────────────────────
print("\n" + "=" * 60)
print("HASIL AKHIR PERBANDINGAN MODEL")
print("=" * 60)
print(f"Random Forest : {acc_rf*100:.2f}%")
print(f"XGBoost       : {acc_xgb*100:.2f}%")

if acc_rf >= acc_xgb:
    best = 'random_forest'
    print(f"\n🏆 Model terbaik: RANDOM FOREST")
else:
    best = 'xgboost'
    print(f"\n🏆 Model terbaik: XGBOOST")

# Simpan info model terbaik
import json
model_info = {
    'best_model': best,
    'rf_accuracy': float(acc_rf),
    'xgb_accuracy': float(acc_xgb),
    'classes': list(le.classes_),
    'feature_names': feature_names,
    'total_data': len(X)
}
with open('model/model_info.json', 'w') as f:
    json.dump(model_info, f, indent=2)

print(f"\n✅ Semua model tersimpan di folder model/")
print("✅ Training selesai! Siap lanjut ke pembuatan web app.")