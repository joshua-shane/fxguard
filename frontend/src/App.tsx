import { useEffect, useState } from "react";

type Health = { status: string; service: string; env: string };

export default function App() {
  const [health, setHealth] = useState<Health | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/health")
      .then((r) => r.json() as Promise<Health>)
      .then(setHealth)
      .catch(() => setError("API unreachable — is `docker compose up` running?"));
  }, []);

  return (
    <main style={{ fontFamily: "system-ui", padding: "2rem", maxWidth: 640 }}>
      <h1>FXGuard</h1>
      <p>Secure currency exchange with fraud, AML and rate-manipulation detection.</p>
      <section aria-label="api-status">
        <h2>API status</h2>
        {error && <p style={{ color: "crimson" }}>{error}</p>}
        {health && (
          <p>
            {health.service}: <strong>{health.status}</strong> ({health.env})
          </p>
        )}
        {!health && !error && <p>Checking…</p>}
      </section>
    </main>
  );
}
