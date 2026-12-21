# NETRAXIS

**SEE BEYOND THE NETWORK.**  
*Detect. Analyze. Investigate.*  
Advanced Behavioral Intrusion Detection & Lateral Movement Intelligence.

## Overview

NETRAXIS is a behavioral intrusion detection system designed to analyze synthetic network flow data, detect anomalies, identify likely lateral-movement activity, and present findings in an **Angular-based Analyst Dashboard** powered by a **FastAPI REST API** and **MongoDB Atlas** database.

The system reads CSV batches from the `backend/data/raw` folder, cleans and normalizes the records, creates rolling behavioral features, learns per-host baselines, applies an Isolation Forest model, evaluates lateral-movement heuristics, calculates a normalized risk score, stores the results in MongoDB, and presents live security analytics in an Angular SPA.

## Problem Statement

The system detects East-West lateral movement in enterprise network traffic. It uses host-level behavioral baselines and traffic heuristics to identify suspicious patterns such as:

- unusually large numbers of new internal destinations,
- abnormal internal connection bursts,
- destination diversity and port diversity spikes,
- traffic behavior that differs from a host's historical baseline,
- ML-based structural anomalies on engineered behavioral features.

## Architecture

```text
[ Raw Network CSVs ]
        ↓
[ backend/preprocessing.py ]          (Data Validation & Cleaning)
        ↓
[ backend/src/feature_engineering.py ] (15-min Rolling Temporal Features)
        ↓
[ backend/src/baseline.py ]            (Median / MAD Host Baselines)
        ↓
[ backend/src/anomaly_detector.py ]    (Isolation Forest ML Model)
        ↓
[ backend/src/lateral_movement.py ]    (East-West Pivot Heuristics)
        ↓
[ backend/src/risk_scoring.py ]        (0-100 Risk Aggregation & Triaging)
        ↓
[ backend/src/database.py ]            (MongoDB Bulk Persistence)
        ↓
[ MongoDB (`ids_project`) ]
        ↓
[ FastAPI REST API (`backend/src/api.py`) ]  (Port 8000)
        ↓
[ Angular Frontend (`frontend/`) ]   (Port 4200)
```

## Technology Stack

| Layer | Technology | Purpose |
| --- | --- | --- |
| Frontend | Angular 21, Chart.js, HTML5 Canvas, CSS | Single Page Application dashboard, charts, live alert feed, and host communication graph |
| Backend API | FastAPI, Uvicorn | High-performance async REST API providing data endpoints |
| ML & Detection | Python, pandas, numpy, scikit-learn, joblib | Data processing, feature engineering, Isolation Forest model, and threat scoring |
| Database | MongoDB via PyMongo | Document storage for events, alerts, and baseline metadata |
| Environment | python-dotenv | Connection configuration |

## Angular Frontend Features

- **6 Summary KPI Cards**: Total Events, Normal Events, Anomalies, Potential Lateral Movement Alerts, High/Critical Alerts, and Suspicious Hosts.
- **Threat Intelligence Visualizations**:
  - Event & Alert Timeline Chart (Line chart)
  - Risk Level Distribution (Doughnut chart for `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
  - Top Suspicious Source IPs (Bar chart)
  - Destination Analysis (Bar chart of top targeted hosts)
  - Protocol Distribution (Pie chart of `TCP` vs `UDP`)
  - Target Port Distribution (Bar chart of targeted ports)
  - Host Communication Network Graph (Canvas rendering host connections)
- **Live Alert Feed Table**:
  - Filterable by Source IP, Risk Level, Alert Type, and Date/Time.
  - Interactive **Alert Inspection Modal** detailing Alert ID, sub-engine scores, timestamps, and full list of forensic reasons.

## How to Run the Application

### CSV Analysis

The dashboard includes a **CSV Analysis** page at `/csv-analysis`. It accepts one network-flow CSV, validates it, computes the same rolling behavioral features used by the pipeline, applies the saved Isolation Forest artifact, evaluates available host baselines and lateral-movement rules, and returns an isolated analysis result. Uploaded rows and generated alerts are not inserted into `network_events`, `alerts`, or `host_baselines`.

The endpoint is:

```text
POST /api/analyze-csv
Content-Type: multipart/form-data
file=<traffic.csv>
mode=historical   # historical or file-only
```

Required columns are `Timestamp`, `Source_IP`, `Destination_IP`, `Source_Port`, `Destination_Port`, `Protocol`, `Flow_Duration`, `Total_Packets`, and `Total_Bytes`. `Label` is optional and is used only for reporting. Protocols must be `TCP` or `UDP`; IPs, ports, timestamps, numeric values, and infinite values are validated again on the backend.

The default upload limit is 25 MB and the default processing limit is 25,000 rows. These can be changed with `IDS_MAX_CSV_UPLOAD_BYTES`, `IDS_MAX_CSV_ROWS`, and `IDS_MODEL_PATH`. Historical mode uses saved host baselines when the uploaded source IP is known. Unknown hosts are explicitly marked as baseline-unavailable and are not silently classified as normal. File-only mode learns a clearly labelled file-relative baseline from the first 30% of each host's uploaded records when enough records exist; it does not claim historical coverage.

The page provides summary cards, Chart.js classification/risk/source/port charts, and a focused source-IP analysis table. The endpoint returns a lightweight response by default; API callers that explicitly need record-level, destination, edge, and alert detail can send `include_records=true`. Records with unavailable historical baselines are surfaced in warnings and source results include `baseline_available`, `baseline_source`, detector scores, risk level, and exact reasons.

### 1. Prerequisites
- Python 3.9+ (with `dnspython` for `mongodb+srv://` Atlas URIs)
- Node.js 22+ & Angular CLI 21+
- MongoDB Atlas cluster (`cluster0.l9jmpd5.mongodb.net`) or local MongoDB configured via `.env`

### Environment Variables

Copy `backend/.env.example` to `backend/.env` (never commit `.env`) and configure your real credentials:

```text
MONGODB_URI=mongodb+srv://<DB_USERNAME>:<NEW_PASSWORD>@cluster0.l9jmpd5.mongodb.net/ids_project?retryWrites=true&w=majority
MONGO_DB_NAME=ids_project
MONGO_TIMEOUT_MS=10000
```

Both `MONGODB_URI` and `MONGO_URI` are accepted by `backend/src/database.py`. If `MONGO_DB_NAME` is set it takes precedence; otherwise the database name is parsed from the URI path (defaulting to `ids_project`). Authentication cookie, CSRF, rate-limit, and CORS settings are documented in `backend/.env.example`.

Provision the initial username/password accounts (idempotent; skips existing usernames; Argon2id hashed; no roles):

```bash
cd backend
python src/seed_users.py
```

Or manage individual accounts with `python src/manage_users.py create-user --username admin` (run from `backend/`).

### 2. Install Dependencies
```bash
# Install Python backend dependencies
cd backend
pip install -r requirements.txt

# Install Angular frontend dependencies (in a new terminal)
cd frontend
npm install
```

### 3. Run the Data Pipeline
Populate MongoDB with the synthetic dataset (100,000 records):
```bash
cd backend
python src/pipeline.py
```

### 4. Start the FastAPI Backend Server
```bash
cd backend
python -m uvicorn src.api:app --host 0.0.0.0 --port 8000 --reload
```
The API server will run at `http://localhost:8000`. API documentation is available at `http://localhost:8000/docs` when `ENABLE_API_DOCS=true`.

### 5. Start the Angular Frontend
In a new terminal:
```bash
cd frontend
npx ng serve --open
```
The Angular dashboard will open automatically in your browser at `http://localhost:4200`.

## Project Structure

```text
NETRAXIS/
├── backend/                     # FastAPI, ML Engine, Data & Tests
│   ├── .env                     # Local secrets (gitignored)
│   ├── .env.example
│   ├── .dockerignore
│   ├── Dockerfile
│   ├── Procfile
│   ├── preprocessing.py
│   ├── requirements.txt
│   ├── analysis_output/         # EDA results and plots
│   ├── data/
│   │   ├── raw/
│   │   └── processed/
│   ├── dataset/                 # Raw batch CSV archive
│   ├── docs/                    # Phase & ML analysis reports
│   ├── src/
│   │   ├── api.py               # FastAPI REST Server
│   │   ├── auth.py              # Argon2id Auth, Sessions, CSRF, Rate Limit
│   │   ├── database.py          # MongoDB Abstraction Layer
│   │   ├── alert_manager.py
│   │   ├── anomaly_detector.py
│   │   ├── anomaly_detector.pkl
│   │   ├── baseline.py
│   │   ├── csv_analysis.py
│   │   ├── dashboard.py
│   │   ├── evaluation.py
│   │   ├── feature_engineering.py
│   │   ├── lateral_movement.py
│   │   ├── manage_users.py
│   │   ├── pipeline.py
│   │   ├── risk_scoring.py
│   │   └── seed_users.py
│   └── tests/
│       ├── test_auth.py
│       ├── test_csv_analysis.py
│       ├── test_evaluation.py
│       └── test_risk_scoring.py
├── frontend/                    # Angular 21 Application
│   ├── public/
│   ├── src/
│   │   ├── app/
│   │   │   ├── config/
│   │   │   ├── guards/
│   │   │   ├── interceptors/
│   │   │   ├── pages/
│   │   │   ├── services/
│   │   │   ├── shared/
│   │   │   ├── app.routes.ts
│   │   │   ├── app.spec.ts
│   │   │   ├── auth.spec.ts
│   │   │   └── app.ts
│   │   ├── environments/
│   │   └── main.ts
│   ├── angular.json
│   ├── netlify.toml
│   ├── nginx.conf
│   ├── package.json
│   └── vercel.json
├── .gitignore
├── DEPLOYMENT.md
├── README.md
├── render.yaml
└── run.md
```
