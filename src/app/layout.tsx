import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  weight: ["400", "500"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "SpanBrake — Telemetry Control Desk for AI Release Gates",
  description:
    "1-line @sentry/node companion plugin that halts tainted AI release approvals inside Sentry Agent Tracing spans (+0 extra spans).",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable} dark`}>
      <body className="min-h-screen bg-[#09090B] text-[#FAFAFA] antialiased selection:bg-[#E5C158]/20 selection:text-[#FAFAFA]">
        {children}
      </body>
    </html>
  );
}
