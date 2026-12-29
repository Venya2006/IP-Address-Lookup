# IP Address Lookup

**A Multi-Source IP Intelligence and Threat Assessment Tool**

**Live demo:** https://ip-addresslookup.onrender.com


IP Address Lookup is a web-based cybersecurity tool designed to simplify the investigation of IP addresses by consolidating network intelligence, geolocation data, threat intelligence and security-related information from multiple external sources into a single interface.

When investigating an unfamiliar IP address, security analysts often need to consult several platforms to understand its origin, identify the network responsible for it and determine whether it has been associated with suspicious or malicious activity. Switching between these services can make the investigation process time-consuming and inconvenient.

IP Address Lookup  addresses this problem by bringing these different sources of information together into one structured report. It analyses the collected information against a set of predefined risk rules to assign an overall risk classification — **Low, Medium, High or Critical** — and provides the underlying indicators that contribute to that assessment.

The aim is to make initial IP address investigations more accessible, organised and efficient by providing both the relevant technical information and a clearer understanding of potential security risks.

---

## Key Features

- **Multi-Source IP Intelligence:** Collects information from several threat intelligence, network registration, geolocation and DNS services.
- **Risk Assessment:** Evaluates collected indicators and classifies IP addresses into four risk levels: Low, Medium, High and Critical.
- **Threat Intelligence Analysis:** Identifies malicious reputation indicators using VirusTotal, AbuseIPDB and external blocklists.
- **Network and Geolocation Information:** Provides details about an IP address's geographical location, network ownership, ISP and autonomous system.
- **Exposure Detection:** Retrieves available information about open ports, known vulnerabilities, hostnames and associated network services.
- **Security Indicators:** Checks whether an IP address is associated with known malicious infrastructure, including botnet servers, spam networks and Tor exit nodes.
- **Resilient Data Collection:** Allows available results from other sources to be displayed even when an individual service is unavailable.
- **Result Caching:** Stores lookup results locally in SQLite for six hours to reduce repeated API requests and conserve API quotas.

---

## How It Works

IP Address Lookup  follows a multi-stage process to collect, analyse and present information about an IP address.

1. **IP Address Input:** The user enters an IPv4 or IPv6 address through the React interface.
2. **Input Validation:** The frontend validates the IP address format before submitting it to the Flask backend, which performs its own validation.
3. **Address Classification:** The backend determines whether the address is public or private. Private addresses are handled locally and are not submitted to external intelligence services.
4. **Information Collection:** For public IP addresses, the backend retrieves information from external APIs, DNS services and locally downloaded threat intelligence feeds.
5. **Risk Evaluation:** The collected indicators are passed to `verdict.py`, where predefined rules determine the overall risk classification and suggested response.
6. **Report Generation:** The results are returned to the frontend and presented in organised sections, allowing users to review the IP address's reputation, network information, exposures and other security indicators.

---

## Information Provided

### 1. Risk Assessment

Provides an overall security classification to help users understand the potential risk associated with an IP address.

| Risk Level | Description |
|---|---|
| Low | No significant indicators of malicious activity were identified, or the address is private. |
| Medium | Some suspicious indicators exist, but they do not meet the criteria for a high-risk classification. |
| High | Strong malicious indicators have been identified, such as multiple security vendor detections or a high abuse confidence score. |
| Critical | Two or more high-risk indicators have been identified. |

The report also identifies the reasons contributing to the assigned risk level, rather than presenting a classification without supporting information.

**Note:** A Low risk classification does not guarantee that an IP address is safe. Results depend on the availability, accuracy and freshness of the underlying intelligence sources.

### 2. Geolocation Information

Provides an estimated geographical location associated with the IP address, including:

- Country and region
- City
- Latitude and longitude
- Time zone
- Map reference

Geolocation information is approximate and identifies a general geographical area rather than an exact physical location or individual.

### 3. Network Information

Provides technical details to help identify the network associated with the IP address.

- **CIDR:** Identifies the network range to which the IP address belongs.
- **ASN:** The Autonomous System Number identifying the network responsible for routing the address.
- **ISP:** The Internet Service Provider associated with the address.
- **Reverse DNS:** Retrieves the hostname associated with the IP address, where available.
- **Domain and Usage Type:** Provides available domain associations and network classifications, such as residential or data centre infrastructure.

### 4. VirusTotal Analysis

Uses VirusTotal to check the IP address against multiple security vendors and identify potential malicious activity.

The report includes:

- Number of security vendors flagging the IP address.
- Total number of vendors analysed.
- Names of vendors reporting malicious activity.
- A visual progress indicator showing the proportion of flagged vendors.

### 5. Abuse Reports

Uses AbuseIPDB to retrieve community-reported abuse information.

The report includes:

- Abuse confidence score (0–100).
- Total number of reported incidents.
- Date of the most recent report.

These indicators help identify IP addresses that may have been associated with activities such as brute-force attempts, suspicious connections or spam distribution.

### 6. Exposures and Blocklists

Uses Shodan InternetDB and external threat intelligence feeds to identify potential security exposures and known malicious infrastructure.

Information includes:

- **Open Ports:** Network ports identified as accepting connections.
- **Known Vulnerabilities:** Available vulnerability information associated with the IP address.
- **Hostnames and Tags:** Associated hostnames and classification labels.
- **Spamhaus DROP:** Checks whether the address belongs to a network range listed in the Spamhaus Don't Route Or Peer list.
- **Feodo Tracker:** Checks for associations with known botnet command-and-control infrastructure.
- **Tor Exit List:** Identifies whether the IP address is recognised as a Tor exit node.

### 7. SSL Certificate and JARM Fingerprint

Provides additional information about the server's TLS configuration and network fingerprint.

- **SSL/TLS Certificate:** Displays available certificate information, including the subject, issuer and expiry date.
- **JARM Fingerprint:** Retrieves a TLS server fingerprint that can help identify and compare similar server configurations.

---

## Risk Evaluation Methodology

IP Address Lookup  uses a predefined rule-based approach to evaluate collected threat intelligence indicators.

Rather than relying on a single reputation score, the system considers multiple indicators when assigning a risk classification.

| Risk Level | Evaluation Criteria |
|---|---|
| Critical | Two or more High-risk indicators are identified. |
| High | Listed in Spamhaus DROP, identified as an online Feodo botnet server, flagged by five or more VirusTotal vendors, AbuseIPDB score of 75 or above, or a note explicitly marking the IP as malicious. |
| Medium | Any other VirusTotal detection, an offline Feodo server, AbuseIPDB score of 25 or above, a Tor exit node, or insufficient information for a confident assessment. |
| Low | A private IP address, a note explicitly marking the address as safe, or no identified indicators of abuse. |
---

## Data Sources

IP Address Lookup  integrates information from the following services and threat intelligence providers.

| Data Category | Source |
|---|---|
| Geolocation | ip-api.com |
| Network Information | VirusTotal, RDAP, ip-api.com, AbuseIPDB and DNS |
| IP Reputation and Vendor Detections | VirusTotal |
| Abuse Reports | AbuseIPDB |
| Open Ports and Vulnerabilities | Shodan InternetDB |
| Malicious Network Ranges | Spamhaus DROP |
| Botnet Infrastructure | Feodo Tracker |
| Tor Exit Nodes | Tor exit list |
| SSL Certificate and JARM | VirusTotal |

---

## Technical Architecture

IP Address Lookup  uses a frontend-backend architecture, with React responsible for the user interface and Flask handling validation, data collection and risk assessment.

**Frontend**
- React
- Vite
- CSS
- SVG

**Backend**
- Python
- Flask
- SQLite

**External Services and Intelligence Sources**
- VirusTotal API
- AbuseIPDB API
- ip-api.com
- Shodan InternetDB
- RDAP
- DNS lookups
- Spamhaus DROP
- Feodo Tracker
- Tor exit list

### Project Structure

```text
ip-address-lookup/
│
├── backend/
│   ├── server.py          # Flask API
│   ├── sources.py         # External service lookups
│   ├── feeds.py           # Threat intelligence feeds
│   ├── verdict.py         # Risk assessment rules
│   ├── store.py           # SQLite cache and notes
│   ├── check_sources.py   # Service availability checks
│   └── tests/             # Backend unit tests
│
└── web/
    └── src/
        ├── App.jsx
        ├── helpers.jsx
        ├── components/
        └── styles/
```

---

## Installation and Setup

### Prerequisites

- Python 3.10 or later
- Node.js 18 or later
- VirusTotal API key
- AbuseIPDB API key

### 1. Clone the Repository

```bash
git clone https://github.com/Venya2006/IP-Address-Lookup.git
cd IP-Address-Lookup
```

### 2. Configure API Keys

Create a `.env` file inside the `backend` directory:

```env
ABUSEIPDB_API_KEY=your_key_here
VIRUSTOTAL_API_KEY=your_key_here
```

Keep your API keys private and do not commit the `.env` file to the repository.

### 3. Set Up and Run the Backend

**Windows (PowerShell)**

```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python check_sources.py
python server.py
```

If PowerShell blocks virtual environment activation, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

Then activate the environment again.

**macOS / Linux**

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python check_sources.py
python server.py
```


### 4. Set Up and Run the Frontend

Open a second terminal:

```bash
cd web
npm install
npm run dev
```

Open the application in your browser:

**http://localhost:5173**

### 5. Run Backend Tests

From the project directory:

**Windows (PowerShell)**

```powershell
cd backend
.venv\Scripts\Activate.ps1
python -m unittest discover tests
```

**macOS / Linux**

```bash
cd backend
source .venv/bin/activate
python -m unittest discover tests
```

---

## Deployment on Render

The application is deployed on Render as two services: a static site for the React frontend and a web service for the Flask backend.

### Backend (Web Service)

| Setting | Value |
|---|---|
| Root Directory | `backend` |
| Build Command | `pip install -r requirements.txt` |
| Start Command | `gunicorn server:app --timeout 120` |

| Environment Variable | Value |
|---|---|
| `ABUSEIPDB_API_KEY` | Your AbuseIPDB API key |
| `VIRUSTOTAL_API_KEY` | Your VirusTotal API key |
| `FRONTEND_URL` | `https://ip-addresslookup.onrender.com` |

### Frontend (Static Site)

| Setting | Value |
|---|---|
| Root Directory | `web` |
| Build Command | `npm install && npm run build` |
| Publish Directory | `dist` |

| Environment Variable | Value |
|---|---|
| `VITE_API_URL` | The address of your backend service |

`VITE_API_URL` is read when the frontend is built, so redeploy the frontend after changing it.

---

## Caching and Data Handling

To reduce unnecessary API requests and improve lookup efficiency, IP Address Lookup  implements local caching using SQLite.

- Lookup results are cached for six hours.
- Threat intelligence blocklists are downloaded once per day.
- External service failures do not prevent the system from displaying results obtained from other available sources.
- Warnings are provided when a service is unavailable or information cannot be retrieved.

Private IP addresses, such as `192.168.1.1`, are not submitted to external intelligence services because they are not publicly routable. Only a local reverse DNS lookup is performed.

---

## Limitations

- **VirusTotal API:** The free API has a limit of four requests per minute and 500 requests per day. Its free public API is not permitted for commercial use or business workflows.
- **AbuseIPDB API:** The free plan provides a limit of 1,000 checks per day.
- **ip-api.com:** The free service is restricted to non-commercial use.
- **No Authentication:** The application does not currently implement user authentication. Anyone who can reach the deployed API can run lookups, which uses the API quotas, and can add or delete notes.
- **Temporary Storage on Render:** On Render's free plan, saved notes and cached results are lost when the backend restarts or redeploys.
- **Third-Party Dependencies:** The accuracy and completeness of results depend on the external services and their available data.
- **No Guarantee of Safety:** An IP address receiving a Low classification may still be associated with malicious activity that has not yet been detected or reported.
- **Scope of Analysis:** IP Address Lookup  performs IP-based intelligence checks. It does not analyse files, URLs or domains as independent investigation targets.

IP Address Lookup  is intended as a learning project and an initial IP investigation tool. It consolidates information from multiple sources but does not replace dedicated security platforms or a comprehensive forensic investigation.

---

## Acknowledgements

IP Address Lookup  was developed as a cybersecurity learning project to explore IP intelligence gathering, threat assessment, API integration and security information analysis.

AI tools were used to a limited extent to assist with parts of the development process.

