import { Geolocation, Network, Exposure, LocalAddress } from './InfoCards.jsx';
import { VirusTotalCard, AbuseReports, Certificate } from './SecurityCards.jsx';
import { addressTypes } from '../helpers.jsx';

function IpHeading({ report }) {
  return (
    <div className="report_head">
      <h2 className="report_ip">{report.ipAddress}</h2>
      <p className="ip_type">{[`IPv${report.ipVersion}`, ...addressTypes(report)].join(' · ')}</p>
    </div>
  );
}

function Risk({ level, reasons, isPublic }) {
  return (
    <div className={`card decision decision_${level.toLowerCase()}`}>
      <p className="decision_summary">{level} risk</p>
      <ul>
        {reasons.map((reason) => <li key={reason}>{reason}</li>)}
        {level === 'Low' && isPublic && <li>This does not prove it is safe.</li>}
      </ul>
    </div>
  );
}

export default function Report({ report }) {
  const { geo = {}, abuseipdb, virustotal, internetdb } = report.sources;

  return (
    <section className="report">
      <IpHeading report={report} />
      <Risk level={report.risk} reasons={report.reasons} isPublic={report.is_global} />

      {/* Message if a source could not be checked. */}
      {report.warnings.length > 0 && (
        <div className="alert">
          {report.warnings.map((warning) => <div key={warning}>{warning}</div>)}
        </div>
      )}

      {report.is_global ? (
        <div className="details">
          <Geolocation geo={geo} />
          <Network cidr={report.cidr} geo={geo} abuseData={abuseipdb || {}} />

          <VirusTotalCard virusTotal={virustotal} ip={report.ipAddress} />

          <AbuseReports abuseData={abuseipdb}/>
          <Exposure shodan={internetdb} report={report} />

          <Certificate virusTotal={virustotal} />
        </div>
      ) : (
        // Private addresses have no public records.
        <LocalAddress report={report} />
      )}
    </section>
  );
}