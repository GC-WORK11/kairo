import { NextRequest, NextResponse } from "next/server";
import {
  decide,
  type OsvAdvisory,
  type PackageIntelligence,
} from "@/lib/decide";

export const dynamic = "force-dynamic";

interface NpmPackument {
  time?: Record<string, string>;
  versions?: Record<
    string,
    {
      scripts?: Record<string, string>;
      license?: string;
      dist?: { attestations?: { url?: string } };
    }
  >;
  license?: string;
}

async function fetchNpmIntelligence(
  name: string,
  version: string | null
): Promise<Partial<PackageIntelligence> & { resolvedVersion: string | null }> {
  const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`, {
    headers: { accept: "application/json" },
    next: { revalidate: 300 },
  });
  if (!res.ok) {
    return { resolvedVersion: null };
  }
  const doc: NpmPackument & { "dist-tags"?: Record<string, string> } = await res.json();
  const resolvedVersion =
    version && doc.versions?.[version] ? version : (doc["dist-tags"]?.latest ?? null);
  if (!resolvedVersion || !doc.versions?.[resolvedVersion]) {
    return { resolvedVersion: null };
  }
  const meta = doc.versions[resolvedVersion];
  const publishedAt = doc.time?.[resolvedVersion];
  const publishAgeSeconds = publishedAt
    ? Math.max(0, Math.floor((Date.now() - new Date(publishedAt).getTime()) / 1000))
    : null;
  const scripts = meta.scripts ?? {};
  return {
    resolvedVersion,
    publish_age_seconds: publishAgeSeconds,
    has_postinstall_script: "postinstall" in scripts,
    has_install_script: "install" in scripts,
    has_prepare_script: "prepare" in scripts,
    has_provenance: Boolean(meta.dist?.attestations?.url),
    license: meta.license ?? doc.license ?? null,
  };
}

async function fetchOsvAdvisories(
  name: string,
  version: string
): Promise<OsvAdvisory[]> {
  try {
    const res = await fetch("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        package: { name, ecosystem: "npm" },
        version,
      }),
    });
    if (!res.ok) return [];
    const data = await res.json();
    const vulns = (data.vulns ?? []) as Array<{
      id: string;
      summary?: string;
      modified: string;
      database_specific?: { severity?: string };
      severity?: Array<{ score: string }>;
    }>;
    return vulns.map((v) => ({
      id: v.id,
      severity:
        v.database_specific?.severity ??
        (v.severity?.[0]?.score?.includes("CRITICAL") ? "CRITICAL" : "UNKNOWN"),
      summary: v.summary ?? "No summary available",
      modified: v.modified,
    }));
  } catch {
    return [];
  }
}

export async function GET(req: NextRequest) {
  const q = req.nextUrl.searchParams.get("package") ?? "";
  const trimmed = q.trim().replace(/^npm install\s+/, "").replace(/^(install|add|i)\s+/, "");
  if (!trimmed) {
    return NextResponse.json(
      { error: "pass ?package=name or name@version" },
      { status: 400 }
    );
  }
  const at = trimmed.lastIndexOf("@");
  const name = (at > 0 ? trimmed.slice(0, at) : trimmed).toLowerCase();
  const version = at > 0 ? trimmed.slice(at + 1) : null;

  if (!/^[a-z0-9@/_\-.]+$/i.test(name) || name.length > 200) {
    return NextResponse.json({ error: "invalid package name" }, { status: 400 });
  }

  const npm = await fetchNpmIntelligence(name, version);
  if (!npm.resolvedVersion) {
    return NextResponse.json(
      { error: `package not found on npm: ${name}` },
      { status: 404 }
    );
  }

  const advisories = await fetchOsvAdvisories(name, npm.resolvedVersion);

  const intelligence: PackageIntelligence = {
    package: name,
    publish_age_seconds: npm.publish_age_seconds ?? null,
    has_postinstall_script: npm.has_postinstall_script ?? false,
    has_install_script: npm.has_install_script ?? false,
    has_prepare_script: npm.has_prepare_script ?? false,
    has_provenance: npm.has_provenance ?? false,
    license: npm.license ?? null,
    osv_advisories: advisories,
  };

  const verdict = decide(intelligence);

  const substituted = Boolean(version && version !== npm.resolvedVersion);
  return NextResponse.json({
    package: name,
    version: npm.resolvedVersion,
    requested_version: version,
    substituted,
    ecosystem: "npm",
    command: `npm install ${name}@${npm.resolvedVersion}`,
    checked_at: new Date().toISOString(),
    ...verdict,
  });
}
