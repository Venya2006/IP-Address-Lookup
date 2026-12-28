// VirusTotal, abuse reports and certificate.
import { DetailCard } from './InfoCards.jsx';
import { formatDate } from '../helpers.jsx';

function ProgressCircle({ abuseData }) {
    const radius = 80;
    const stroke = 10;
    const circumference = 2 * Math.PI * radius;

    const value = Number(abuseData.abuseConfidenceScore) || 0;
    const progress = Math.min(Math.max(value / 100, 0), 1);

    const offset = circumference * (1 - progress);

    return (
        <svg width="200" height="200">
            {/* Background Circle */}
            <circle
                cx="100"
                cy="100"
                r={radius}
                stroke="#0e464996"
                strokeWidth={stroke}
                fill="none"
            />

            {/* Progress Circle */}
            <circle
                cx="100"
                cy="100"
                r={radius}
                stroke="#74ffec"
                strokeWidth={stroke}
                fill="none"
                strokeDasharray={circumference}
                strokeDashoffset={offset}
                strokeLinecap="round"
                transform="rotate(-90 100 100)"
            />
            <text
                x="100"
                y="105"
                textAnchor="middle"
                fontSize="30"
                fontWeight="bold"
                fill="currentColor"
            >
                {value}
            </text>

            <text
                x="100"
                y="125"
                textAnchor="middle"
                fontSize="11"
                fill="currentColor"
            >
                /100
            </text>
        </svg>
    );
}

function ProgressCircle2({ virusTotal }) {
    const radius = 80;
    const stroke = 10;
    const circumference = 2 * Math.PI * radius;

    const value = Number(virusTotal.flagged.length) || 0;
    const progress = virusTotal.total ? Math.min(value / virusTotal.total, 1) : 0;

    const offset = circumference * (1 - progress);

    return (
        <svg width="200" height="200">
            {/* Background Circle */}
            <circle
                cx="100"
                cy="100"
                r={radius}
                stroke="#0e464996"
                strokeWidth={stroke}
                fill="none"
            />

            {/* Progress Circle */}
            <circle
                cx="100"
                cy="100"
                r={radius}
                stroke="#74ffec"
                strokeWidth={stroke}
                fill="none"
                strokeDasharray={circumference}
                strokeDashoffset={offset}
                strokeLinecap="round"
                transform="rotate(-90 100 100)"
            />
            <text
                x="100"
                y="105"
                textAnchor="middle"
                fontSize="30"
                fontWeight="bold"
                fill="currentColor"
            >
                {value}
            </text>

            <text
                x="100"
                y="125"
                textAnchor="middle"
                fontSize="15"
                fill="currentColor"
            >
                {`/${virusTotal.total}`}
            </text>
        </svg>
    );
}

export function VirusTotalCard({ virusTotal, ip }) {

  return (
    <section className="card detail wide">
      <h3 className="detail_title">VirusTotal</h3>

      {!virusTotal?.found ? <p className="muted">No VirusTotal result.</p> : (
      <div className="vt_layout">
        <div className="vt_numbers">
          <ProgressCircle2 virusTotal={virusTotal} />
        </div>

        {virusTotal.flagged.length > 0 && (
          <div className="vt_vendor_section">
            <h4>Flagged vendors</h4>
            <ul className="vendors">
              {virusTotal.flagged.map((entry) => (
                <li key={entry.vendor} className={`vendor vendor--${entry.category}`}>
                  <strong>{entry.vendor}</strong> {entry.result || entry.category}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
      )}

      <a className="link" target="_blank" rel="noreferrer"
        href={`https://www.virustotal.com/gui/ip-address/${ip}`}>
        Open in VirusTotal
      </a>
    </section>
  );
}


export function AbuseReports({ abuseData}) {

  return (
    <DetailCard
      title="Abuse confidence"
      rows={[
        ['Total reports', abuseData?.totalReports],
        ['Last reported', formatDate(abuseData?.lastReportedAt)],
      ]}
    >
      <div className="abuse_circle">
        {abuseData? <ProgressCircle abuseData={abuseData} />: <p className="muted">No AbuseIPDB result.</p>}
      </div>
    </DetailCard>
  );
}

// "de1b1e" -> "de:1b:1e", with 15 pairs on a line.
const formatHex = (value) =>
  (String(value).match(/.{1,2}/g) || []).join(':').replace(/((?:..:){15})/g, '$1\n');

// A link that searches VirusTotal for other addresses with the same value.
function SearchLink({ field, value, label = value }) {
  const text = String(value).includes(' ') ? `"${value}"` : value;
  const query = encodeURIComponent(`entity:ip ${field}:${text}`);
  return (
    <a className="link" target="_blank" rel="noreferrer"
      href={`https://www.virustotal.com/gui/search?query=${query}`}>
      {label}
    </a>
  );
}

function NameLinks({ field, parts }) {
  return Object.entries(parts).map(([key, value]) => (
    <span key={key}>
      <SearchLink field={field} value={value} label={`${key}=${value}`} />{' '}
    </span>
  ));
}

function Row({ name, value }) {
  if (value === undefined || value === null || value === '') return null;
  return (
    <div className="cert_row">
      <div className="cert_name">{name}</div>
      <div className="cert_value">{value}</div>
    </div>
  );
}


export function Certificate({ virusTotal }) {
  if (!virusTotal?.found) return null;

  const cert = virusTotal.certificate?.raw;
  // A certificate uses either an RSA key or an EC (elliptic curve) key.
  const rsaKey = cert?.public_key?.rsa;
  const ecKey = cert?.public_key?.ec;
  const algorithm = cert?.cert_signature?.signature_algorithm;
  const signature = cert?.cert_signature?.signature;

  return (
    <section className="card detail cert wide">
      <h3 className="detail_title">Last HTTPS certificate and JARM</h3>
      <div className="cert_list">
        <Row name="JARM fingerprint" value={virusTotal.jarm} />
      </div>

      {!cert ? <p className="muted">No certificate recorded.</p> : (
        <>
          <h4>Data</h4>
          <div className="cert_list">
            <Row name="Version" value={cert.version} />
            <Row name="Serial number"
              value={cert.serial_number } />
            <Row name="Thumbprint"
              value={cert.thumbprint} />
          
          </div>

          <h4>Validity</h4>
          <div className="cert_list">
            <Row name="Issued on" value={cert.validity?.not_before} />
            <Row name="Valid until" value={cert.validity?.not_after} />
          </div>

          <h4>Subject public key info</h4>
          <div className="cert_list">
            <Row name="Public key algorithm" value={cert.public_key?.algorithm} />
            <Row name="Public key" value={rsaKey?.key_size && `${rsaKey.key_size} bit`} />
            <Row name="Modulus" value={rsaKey?.modulus && formatHex(rsaKey.modulus)} />
            <Row name="Exponent" value={rsaKey?.exponent} />
            <Row name="Public point" value={ecKey?.pub && formatHex(ecKey.pub)} />
          </div>

          <h4>Signature</h4>
          <div className="cert_list">
            <Row name={algorithm || 'Value'} value={signature && formatHex(signature)} />
          </div>
        </>
      )}
    </section>
  );
}