// TypeScript port of crates/kairo-core/src/decision.rs — the same six rules,
// the same risk scores, the same verdict shape, run against live npm/OSV data.

export type VerdictType = "Allow" | "Warn" | "Block";

export interface Evidence {
  evidence_type: string;
  source: string;
  detail: string;
}

export interface Verdict {
  verdict: VerdictType;
  risk_score: number;
  title: string;
  summary: string;
  recommended_action: string | null;
  evidence: Evidence[];
}

export interface OsvAdvisory {
  id: string;
  severity: string;
  summary: string;
  modified: string;
}

export interface PackageIntelligence {
  package: string;
  publish_age_seconds: number | null;
  has_postinstall_script: boolean;
  has_install_script: boolean;
  has_prepare_script: boolean;
  has_provenance: boolean;
  license: string | null;
  osv_advisories: OsvAdvisory[];
}

export const BLOCKED_PACKAGES = [
  "event-stream-flat",
  "event-stream-promise",
  "flatmap-stream",
];

const CRITICAL_PACKAGES = ["express", "lodash", "axios", "ws", "minimist"];

function blockedVerdict(
  title: string,
  summary: string,
  extraEvidence: Evidence[] | null
): Verdict {
  const evidence: Evidence[] = [
    { evidence_type: "block_rule", source: "kairo_rules", detail: title },
    ...(extraEvidence ?? []),
  ];
  return {
    verdict: "Block",
    risk_score: 95,
    title,
    summary,
    recommended_action: "Do not install this package.",
    evidence,
  };
}

export function decide(intelligence: PackageIntelligence): Verdict {
  const pkg = intelligence.package;

  // Rule 1: hardcoded block list
  if (BLOCKED_PACKAGES.some((b) => pkg.includes(b))) {
    return blockedVerdict(
      "Known malicious package",
      "This package is on the Kairo block list.",
      null
    );
  }

  // Rule 2: publish age (< 30 minutes = warn, < 5 minutes = block)
  const age = intelligence.publish_age_seconds;
  if (age !== null && age < 1800) {
    const evidence: Evidence = {
      evidence_type: "publish_age",
      source: "npm_registry",
      detail: `${age} seconds old`,
    };
    if (age < 300) {
      return {
        verdict: "Block",
        risk_score: 85,
        title: "Extremely fresh package install",
        summary: `Package ${pkg} was published ${age} seconds ago. This is extremely recent and risky.`,
        recommended_action:
          "Wait at least 24 hours before installing this package, or pin a known stable version.",
        evidence: [evidence],
      };
    }
    return {
      verdict: "Warn",
      risk_score: 55,
      title: "Fresh high-risk package install",
      summary: `Package ${pkg} was published ${age} seconds ago and may not have been audited yet.`,
      recommended_action: "Pin a known stable version or wait 24h.",
      evidence: [evidence],
    };
  }

  // Rule 3: lifecycle scripts
  if (
    intelligence.has_postinstall_script ||
    intelligence.has_install_script ||
    intelligence.has_prepare_script
  ) {
    const scriptType = intelligence.has_postinstall_script
      ? "postinstall"
      : intelligence.has_install_script
        ? "install"
        : "prepare";
    return {
      verdict: "Warn",
      risk_score: 65,
      title: "Package with lifecycle scripts",
      summary: `Package ${pkg} has a ${scriptType} script that will execute during installation.`,
      recommended_action: "Review the package contents before installing.",
      evidence: [
        {
          evidence_type: "lifecycle_script",
          source: "npm_package_json",
          detail: `${scriptType} script present`,
        },
      ],
    };
  }

  // Rule 4: OSV advisories — block CRITICAL/HIGH, warn otherwise
  if (intelligence.osv_advisories.length > 0) {
    const top = intelligence.osv_advisories[0];
    const sev = top.severity.toUpperCase();
    if (sev.includes("CRITICAL") || sev.includes("HIGH")) {
      return blockedVerdict(
        "Known vulnerability",
        `Package ${pkg} has a known advisory: ${top.id} — ${top.summary}`,
        [
          {
            evidence_type: "advisory",
            source: "osv",
            detail: `${top.id} (${top.severity})`,
          },
        ]
      );
    }
    return {
      verdict: "Warn",
      risk_score: 60,
      title: "Package has known advisory",
      summary: `Package ${pkg} has a known advisory: ${top.id} — ${top.summary}`,
      recommended_action: "Review the advisory before installing.",
      evidence: [
        {
          evidence_type: "advisory",
          source: "osv",
          detail: `${top.id} (${top.severity})`,
        },
      ],
    };
  }

  // Rule 5: provenance check for critical packages
  if (CRITICAL_PACKAGES.some((c) => pkg.includes(c)) && !intelligence.has_provenance) {
    return {
      verdict: "Warn",
      risk_score: 45,
      title: "Critical package without provenance",
      summary: `${pkg} is a critical package but lacks npm provenance information.`,
      recommended_action: "Verify the package authenticity manually.",
      evidence: [
        {
          evidence_type: "provenance",
          source: "npm_registry",
          detail: "No provenance statement found",
        },
      ],
    };
  }

  // Rule 6: license checks
  if (intelligence.license) {
    const license = intelligence.license;
    const upper = license.toUpperCase();

    if (upper === "NOASSERTION" || license.length === 0) {
      return {
        verdict: "Warn",
        risk_score: 40,
        title: "Package license unclear",
        summary: `Package ${pkg} has no clear license information (${license}).`,
        recommended_action: "Verify the license before installing.",
        evidence: [
          {
            evidence_type: "license",
            source: "npm_registry",
            detail: `License: ${license}`,
          },
        ],
      };
    }

    if (
      upper.includes("PROPRIETARY") ||
      upper.includes("CLOSED") ||
      upper.includes("COMMERCIAL")
    ) {
      return {
        verdict: "Warn",
        risk_score: 50,
        title: "Proprietary license detected",
        summary: `Package ${pkg} has a proprietary license: ${license}.`,
        recommended_action: "Review the license terms before installing.",
        evidence: [
          {
            evidence_type: "license",
            source: "npm_registry",
            detail: `License: ${license}`,
          },
        ],
      };
    }

    const restrictive =
      upper.includes("GPL-3.0") ||
      upper.includes("GPL-3") ||
      upper.includes("LGPL") ||
      upper.includes("AGPL") ||
      upper.includes("GPL-2.0") ||
      upper.includes("GPL-2");

    if (restrictive) {
      const licenseType = upper.includes("AGPL")
        ? "AGPL"
        : upper.includes("LGPL")
          ? "LGPL"
          : upper.includes("GPL")
            ? "GPL"
            : "restrictive";
      return {
        verdict: "Warn",
        risk_score: 35,
        title: `${licenseType} license detected`,
        summary: `Package ${pkg} has a ${license} license which may have compatibility implications.`,
        recommended_action: "Review license compatibility with your project.",
        evidence: [
          {
            evidence_type: "license",
            source: "npm_registry",
            detail: `License: ${license}`,
          },
        ],
      };
    }
  } else {
    return {
      verdict: "Warn",
      risk_score: 45,
      title: "Package has no license information",
      summary: `Package ${pkg} has no license field in its package metadata.`,
      recommended_action: "Verify the license before installing.",
      evidence: [
        {
          evidence_type: "license",
          source: "npm_registry",
          detail: "No license field found",
        },
      ],
    };
  }

  // Default: ALLOW
  return {
    verdict: "Allow",
    risk_score: 5,
    title: "Package appears safe",
    summary: `No risk factors detected for ${pkg}.`,
    recommended_action: null,
    evidence: [],
  };
}
