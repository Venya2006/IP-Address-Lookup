import { useState } from 'react';
import SearchBox from './components/Search.jsx';
import Report from './components/Report.jsx';
import { looksLikeIp, looksLikeDomain, callApi } from './helpers.jsx';

export default function App() {
  const [ipInput, setIpInput] = useState(''); 
  const [report, setReport] = useState(null); 
  const [errorMessage, setErrorMessage] = useState('');
  const [hasSearched, setHasSearched] = useState(false); 


  async function checkAddress(typedValue) {
    const ip = typedValue.trim();
    setErrorMessage('');

    if (!looksLikeIp(ip) && !looksLikeDomain(ip)) {
      setErrorMessage('Please enter a valid IP address or domain name.');
      return;
    }

    setHasSearched(true);

    try {

      setReport(await callApi('/api/analyze-ip', 'POST', { ip }));
    } catch (error) {

      setReport(null);
      setErrorMessage(error.message);
    }
  }

  function checkExample(exampleIp) {
    setIpInput(exampleIp);
    checkAddress(exampleIp);
  }

  return (
    <div className="page">
      <main className="container">
        {/* Starts in the middle of the screen, goes to the top after a check. */}
        <div className={hasSearched ? 'intro intro_top' : 'intro'}>
          <SearchBox ipInput={ipInput} setIpInput={setIpInput}
            onCheck={checkAddress} onExample={checkExample} />
          {errorMessage && <div className="alert">{errorMessage}</div>}
        </div>
        {report?.domain && (
          <p className="muted">{report.domain} resolves to {report.ipAddress}</p>
        )}
        {report && <Report report={report} />}
      </main>
    </div>
  );
}
