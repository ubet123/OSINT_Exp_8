# Threat Intelligence Aggregation & Analysis Platform

![Dashboard Overview](./images/dashboard-overview.png)

A comprehensive threat intelligence pipeline that collects, normalizes, enriches, and analyzes data from 8+ security APIs to provide actionable threat intelligence with real-time dashboard visualization.

## 🚀 Overview

This project implements an end-to-end threat intelligence pipeline that automates the collection, processing, and analysis of security data from multiple reputable threat intelligence sources. The system provides security teams with prioritized, enriched threat indicators and a comprehensive dashboard for threat monitoring and analysis.

## 🛠️ Setup

### Prerequisites

- Python 3.8+
- API keys for the required threat intelligence services

### Installation

1. **Clone the repository**

```bash
git clone https://github.com/ubet123/OSINT_Exp_8
cd OSINT_Exp.8
```

2. **Create virtual environment**

```bash
python -m venv venv
venv\Scripts\activate
```

3. **Install dependencies**

```bash
pip install -r requirements.txt
```

4. **Configure environment variables**

Create a `.env` file in the root directory with your API keys:

```env
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
SHODAN_API_KEY=your_shodan_key_here
VIRUSTOTAL_API_KEY=your_virustotal_key_here
GREYNOISE_API_KEY=your_greynoise_key_here
ALIENVAULT_OTX_KEY=your_otx_key_here
```

## 🏗️ Project Structure

```text
OSINT_Exp.8/
├── dashboard/                 # Web dashboard 
│   ├── index.html             
│   ├── dashboard.js          
│   └── server.py             # Dashboard server
├── data/                     # Data storage directories
│   ├── raw/                  # Raw collected data from APIs
│   ├── processed/            # Normalized threat data
│   ├── processed_enriched/   # Enriched threat indicators
│   ├── aggregated/           # Combined and correlated data
│   └── cache/                # API response cache
├── scripts/                  # Pipeline processing scripts
│   ├── collect_*.py          # Data collection scripts (8 APIs)
│   ├── normalize_*.py        # Data normalization scripts
│   ├── enrich_*.py           # Data enrichment scripts
│   ├── aggregate_data.py     # Data aggregation script
│   ├── run_person_a.py       # Pipeline runner for APIs (Mitre Attack, Spamhaus, AlineVault OTX)
│   ├── run_person_b.py       # Pipeline runner for APIs (CISA KEV, VirusTotal, GreyNoise)
│   ├── run_person_c.py       # Pipeline runner for APIs (AbuseIPDB, Shodan)
│   └── utils.py              # Common utility functions
├── .env                      # Environment variables (API keys)
├── requirements.txt          # Python dependencies
└── README.md                 # This file
```

---

## 🚀 Usage

### Running the Threat Intelligence Pipeline

1. **For APIs** (Mitre Attack, Spamhaus, AlineVault OTX):

```bash

python scripts/run_person_a.py
```
2. **For APIs** (CISA KEV, VirusTotal, GreyNoise):

```bash
python scripts/run_person_b.py
```

3. **For APIs** (AbuseIPDB, Shodan):

```bash
python scripts/run_person_c.py 
```

4. **Run complete data aggregation**:

```bash
python scripts/aggregate_data.py
```

### Starting the Dashboard

```bash
cd dashboard
python server.py
```

Then open your browser and navigate to: **http://localhost:8000**

---

## 📊 Dashboard Features

### Section 1: Overview

![Overview Section](./images/section-1-overview.png)

- **Total Indicators**: Real-time count of all threat indicators
- **Risk Distribution**: Breakdown of high, medium, and low risk threats
- **Threat Distribution**: Pie chart showing risk level distribution
- **Source Analysis**: Bar chart displaying threats by source API
- **Reputation Scores**: Distribution of threat reputation scores
- **Cross-Source Correlation**: Spider chart showing threat relationships across sources

### Section 2: Threat Analysis by Source

![Threat Analysis Section](./images/section-2-threat-analysis.png)

Detailed analysis for each threat intelligence source:

- **GreyNoise**: Internet background noise and malicious IP analysis
- **CISA KEV**: Known Exploited Vulnerabilities tracking
- **MITRE ATT&CK**: Tactics, techniques, and procedure analysis
- **VirusTotal**: File hash and URL reputation analysis
- **AbuseIPDB**: IP address abuse and blacklist monitoring
- **AlienVault OTX**: Crowd-sourced threat intelligence
- **Shodan**: Internet-connected device intelligence
- **Spamhaus**: Spam and malware infrastructure data

### Section 3: Threat Intelligence Details

![Threat Details Section](./images/section-3-threat-details.png)

- **High-Risk Threats**: Prioritized list of critical threats requiring immediate attention
- **Recent Malware Indicators**: Latest malware signatures and indicators
- **Cross-Referenced Threats**: Threats identified by multiple sources
- **Suspicious Infrastructure**: Potentially malicious infrastructure analysis


## 🛡️ Data Processing Pipeline

### 1. Collection Phase

- Raw data fetched from 8+ threat intelligence APIs
- Rate limiting and error handling implemented
- Data stored in JSONL format with timestamps

### 2. Normalization Phase

- Heterogeneous data converted to common schema
- Indicator types standardized (IP, Domain, Hash, CVE)
- Provenance and source metadata preserved

### 3. Enrichment Phase

- Reputation scoring and risk assessment
- Geographic and organizational context added
- Malware family and campaign attribution
- Confidence scoring and verification

### 4. Aggregation & Correlation

- Deduplication across sources
- Cross-source indicator relationships
- Composite risk scoring
- Timeline analysis

---

## 🔒 Security Considerations

- API keys stored in environment variables
- No sensitive data committed to repository
- Rate limiting to respect API quotas
- Local processing without external data exposure

## 🆘 Troubleshooting

### Common Issues

- **API Rate Limiting**: Check your API quotas and adjust collection frequency
- **Missing Data**: Verify all API keys are correctly set in `.env`
- **Dashboard Not Loading**: Ensure all dependencies are installed and port 8000 is available
- **Pipeline Errors**: Check individual API status and network connectivity
