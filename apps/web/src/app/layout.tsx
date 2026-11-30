import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import { QueryProvider } from "@/components/query-provider";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-sans",
  display: "swap",
});

const jetbrains = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "Kairo — real-time cloud intelligence for AI coding agents",
  description:
    "Your agent is about to install something. Should it? Kairo validates package installs against live risk data — OSV advisories, the npm registry, publish age, lifecycle scripts, license, provenance — before execution.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrains.variable} antialiased`}>
      <body className="min-h-screen bg-stone-950 font-sans text-stone-100 selection:bg-emerald-500/20 selection:text-emerald-100">
        <QueryProvider>
          <div className="flex min-h-screen flex-col">
            <header className="border-b border-stone-800/60">
              <div className="mx-auto flex h-14 max-w-5xl items-center justify-between px-6">
                <a href="/" className="flex items-center gap-2.5">
                  <div className="flex h-6 w-6 items-center justify-center rounded-md bg-stone-100 font-mono text-[11px] font-bold text-stone-950">
                    K
                  </div>
                  <span className="text-sm font-medium tracking-tight text-stone-200">kairo</span>
                </a>
                <nav className="flex items-center gap-6 text-[13px] text-stone-500">
                  <a href="/#rules" className="transition-colors hover:text-stone-200">rules</a>
                  <a href="/#api" className="transition-colors hover:text-stone-200">api</a>
                  <a
                    href="https://github.com/GC-WORK11/kairo"
                    className="transition-colors hover:text-stone-200"
                  >
                    github
                  </a>
                </nav>
              </div>
            </header>
            <main className="flex-1">{children}</main>
          </div>
        </QueryProvider>
      </body>
    </html>
  );
}
