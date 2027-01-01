// QuantumSafe dashboard configuration.
//
// Set the URL below to your deployed backend API (your Render service URL).
// This is the ONLY file you need to edit to connect the dashboard to your API.
//
// Opened from localhost, the value is "" and the dashboard uses
// http://localhost:5000, so local development never talks to the hosted API.
window.QUANTUMSAFE_API = /^(localhost|127\.0\.0\.1)$/.test(location.hostname)
  ? ""
  : "https://quantumsafe-api.onrender.com";
