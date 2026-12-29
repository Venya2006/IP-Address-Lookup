function Hero() {
  return (
    <section className="hero">
      <h1 className="hero_title">IP Address Lookup</h1>
    </section>
  );
}
const EXAMPLE_IPS = ['8.8.8.8', '1.1.1.1', '185.220.101.1', '192.168.1.1'];

export default function SearchBox({ ipInput, setIpInput, onCheck, onExample }) {
  function handleSubmit(event) {
    event.preventDefault(); // stop the browser from reloading the page
    onCheck(ipInput);
  }

  return (
    <>
      <Hero />
      <form className="search" onSubmit={handleSubmit}>
        <input className="search_input" value={ipInput} 
        onChange={(event) => setIpInput(event.target.value)}
        placeholder="Enter IP address or domain" aria-label="IP address" />

        <button className="btn btn-primary" type="submit">Check</button>
      </form>
      <div className="examples">
        <div className="muted">Try</div>
        {EXAMPLE_IPS.map((exampleIp) => (
          <button key={exampleIp} type="button" className="chip" onClick={() => onExample(exampleIp)} >
            {exampleIp}
          </button>
        ))}
      </div>
    </>
  );
}
