// The browser talks to /api/* on the same origin; Next proxies to the REDWing API. No CORS surface is opened.
const API = process.env.REDWING_API_URL ?? "http://127.0.0.1:8000";

/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "standalone",
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${API}/:path*` }];
  },
};

export default nextConfig;
