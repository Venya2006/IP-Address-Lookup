import { formatValue, isEmpty } from '../helpers.jsx';

export function DetailCard({ title, rows, children }) {
  return (
    <section className="card detail">
      <h3 className="detail_title">
        {title}
      </h3>

      {children}

      <div className="detail_list">
        {rows.map(([label, value]) => (
          <div className="detail_row" key={label}>
            <div className="detail_label">{label}</div>
            <div className="detail_value">{formatValue(value)}</div>
          </div>
        ))}
      </div>
    </section>
  );
}

export function Geolocation({ geo }) {
  const hasCoords = !isEmpty(geo.latitude) && !isEmpty(geo.longitude);

  const country = geo.country;
  const mapLink = hasCoords ? (
    <a className="link" target="_blank" rel="noreferrer"
      href={`https://www.openstreetmap.org/?mlat=${geo.latitude}&mlon=${geo.longitude}#map=10/${geo.latitude}/${geo.longitude}`}>
      View map
    </a>
  ) : null;

  return (
    <DetailCard title="Geolocation" rows={[
      ['Country', country],
      ['Region', geo.region],
      ['City', geo.city],
      ['Coordinates', hasCoords ? `${geo.latitude}, ${geo.longitude}` : null],
      ['Time zone', geo.timezone],
      ['Map', mapLink],
    ]} />
  );
}

// CIDR = address range, ASN = network number, ISP = internet provider.
export function Network({ cidr, geo, abuseData }) {
  return (
    <DetailCard title="Network" rows={[
      ['CIDR', cidr],
      ['ASN', geo.asn],
      ['ISP', geo.isp],
      ['Domain', abuseData.domain],
      ['Usage type', abuseData.usageType],
    ]} />
  );
}

// Open ports and weaknesses found by Shodan.
export function Exposure({ shodan, report }) {
  function isListed(listId, listLabel) {
    if (report.lists?.unavailable?.includes(listLabel)) return null;
    return Boolean(report.lists?.hits?.[listId]);
  }

  return (
    <DetailCard title="Exposure (Shodan InternetDB)" rows={[
      ['Open ports', shodan?.ports],
      ['Known vulnerabilities', shodan?.vulns?.slice(0, 15)],
      ['Hostnames', shodan?.hostnames],
      ['Tags', shodan?.tags],
      ['Spamhaus DROP', isListed('spamhaus', 'Spamhaus DROP')],
      ['Feodo botnet server', isListed('feodo', 'Feodo Tracker')],
      ['Tor exit list', isListed('tor', 'Tor exit nodes')],
    ]} />
  );
}

// for private IP address
export function LocalAddress({ report }) {
  return (
    <DetailCard title="Local address details" rows={[
      ['Used for', report.local?.use],
      ['Range', report.local?.range],
      ['Version', `IPv${report.ipVersion}`],
      ['Host name', report.sources.dns?.hostname],
      ['Reachable from the internet', 'No'],
    ]} />
  );
}