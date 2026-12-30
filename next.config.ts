import type { NextConfig } from "next";

const SHARE_SECURITY_HEADERS = [
  { key: "Cache-Control", value: "private, no-store, no-cache, must-revalidate" },
  { key: "Pragma", value: "no-cache" },
  { key: "Referrer-Policy", value: "no-referrer" },
  { key: "X-Robots-Tag", value: "noindex, nofollow" },
  { key: "X-Content-Type-Options", value: "nosniff" },
];

const nextConfig: NextConfig = {
  async headers() {
    return [
      {
        source: "/share/:path*",
        headers: SHARE_SECURITY_HEADERS,
      },
      {
        source: "/api/share/:path*",
        headers: SHARE_SECURITY_HEADERS,
      },
    ];
  },
};

export default nextConfig;
