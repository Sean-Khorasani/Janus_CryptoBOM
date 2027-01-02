#!/usr/bin/env python3
"""Generate deterministic, accessible SVG architecture and scenario diagrams.

Outputs are written to docs/images/diagrams/ and mirrored to
website/assets/diagrams/ so both GitHub Markdown and the static site share the
same source of truth.
"""
from __future__ import annotations

import html
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIRS = [ROOT / "docs" / "images" / "diagrams", ROOT / "website" / "assets" / "diagrams"]

BG = "#07130f"
PANEL = "#0b1a15"
PANEL2 = "#0f241d"
PANEL3 = "#122c24"
BORDER = "#1f4034"
TEXT = "#e6f4ee"
MUTED = "#9eb8ac"
DIM = "#7b998b"
EMERALD = "#34d399"
CYAN = "#22d3ee"
AMBER = "#fbbf24"
RED = "#f87171"
BLUE = "#60a5fa"
VIOLET = "#a78bfa"
SANS = "ui-sans-serif, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"


def esc(value: str) -> str:
    return html.escape(value, quote=True)


def svg_defs() -> str:
    markers = []
    for name, color in [
        ("arrow-muted", MUTED), ("arrow-emerald", EMERALD), ("arrow-cyan", CYAN),
        ("arrow-amber", AMBER), ("arrow-blue", BLUE), ("arrow-red", RED),
    ]:
        markers.append(
            f'<marker id="{name}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            f'<path d="M 0 1 L 9 5 L 0 9 z" fill="{color}"/></marker>'
        )
    return f"""<defs>
  <linearGradient id="bgGrad" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="#0a1d17"/><stop offset="0.55" stop-color="{BG}"/><stop offset="1" stop-color="#081612"/>
  </linearGradient>
  <radialGradient id="glowA" cx="12%" cy="8%" r="55%">
    <stop offset="0" stop-color="#34d399" stop-opacity="0.20"/><stop offset="1" stop-color="#34d399" stop-opacity="0"/>
  </radialGradient>
  <radialGradient id="glowB" cx="90%" cy="85%" r="55%">
    <stop offset="0" stop-color="#22d3ee" stop-opacity="0.14"/><stop offset="1" stop-color="#22d3ee" stop-opacity="0"/>
  </radialGradient>
  <pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse">
    <path d="M 32 0 L 0 0 0 32" fill="none" stroke="#2b5747" stroke-width="0.6" opacity="0.22"/>
  </pattern>
  {''.join(markers)}
</defs>"""


def doc(width: int, height: int, title: str, desc: str, body: str) -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-labelledby="diagram-title diagram-desc">
  <title id="diagram-title">{esc(title)}</title>
  <desc id="diagram-desc">{esc(desc)}</desc>
  {svg_defs()}
  <rect width="{width}" height="{height}" rx="24" fill="url(#bgGrad)"/>
  <rect width="{width}" height="{height}" rx="24" fill="url(#grid)"/>
  <rect width="{width}" height="{height}" rx="24" fill="url(#glowA)"/>
  <rect width="{width}" height="{height}" rx="24" fill="url(#glowB)"/>
  {body}
</svg>
"""


def text(x: float, y: float, value: str, size: int = 13, fill: str = TEXT, weight: str = "400",
         anchor: str = "start", family: str = SANS, opacity: float = 1.0, spacing: str | None = None) -> str:
    ls = f' letter-spacing="{spacing}"' if spacing else ""
    return (f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}" '
            f'fill="{fill}" text-anchor="{anchor}" opacity="{opacity}"{ls}>{esc(value)}</text>')


def lines(x: float, y: float, values: list[str], size: int = 12, fill: str = MUTED, weight: str = "400",
          line_height: float = 18, family: str = SANS) -> str:
    return "".join(text(x, y + i * line_height, value, size=size, fill=fill, weight=weight, family=family)
                   for i, value in enumerate(values))


def rect(x: float, y: float, w: float, h: float, fill: str = PANEL, stroke: str = BORDER, rx: int = 16,
         sw: float = 1.4, opacity: float = 1.0, dash: str | None = None) -> str:
    da = f' stroke-dasharray="{dash}"' if dash else ""
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="{sw}" opacity="{opacity}"{da}/>')


def title_block(title: str, subtitle: str, width: int) -> str:
    return (text(40, 48, title, size=28, weight="700") +
            text(40, 74, subtitle, size=14, fill=MUTED) +
            f'<line x1="40" y1="92" x2="{width - 40}" y2="92" stroke="{BORDER}" stroke-width="1"/>')


def pill(x: float, y: float, label: str, accent: str = EMERALD, width: float | None = None) -> str:
    w = width if width is not None else max(72, len(label) * 7.2 + 26)
    return (f'<rect x="{x}" y="{y}" width="{w}" height="26" rx="13" fill="{PANEL3}" stroke="{accent}" stroke-opacity="0.55" stroke-width="1"/>' +
            text(x + w / 2, y + 17, label, size=11, fill=TEXT, weight="600", anchor="middle"))


def box(x: float, y: float, w: float, h: float, heading: str, body: list[str],
        accent: str = EMERALD, heading_size: int = 16, body_size: int = 12, fill: str = PANEL2,
        rx: int = 16) -> str:
    parts = [rect(x, y, w, h, fill=fill, stroke=accent, rx=rx, sw=1.4, opacity=0.96)]
    parts.append(f'<rect x="{x}" y="{y}" width="5" height="{h - 20}" rx="2.5" fill="{accent}" opacity="0.85" transform="translate(0 10)"/>')
    parts.append(text(x + 22, y + 30, heading, size=heading_size, weight="700", fill=TEXT))
    parts.append(lines(x + 22, y + 54, body, size=body_size, fill=MUTED, line_height=18))
    return "".join(parts)


def arrow(x1: float, y1: float, x2: float, y2: float, color: str = MUTED, marker: str = "arrow-muted",
          dashed: bool = False, sw: float = 1.6, label: str | None = None, label_dx: float = 0,
          label_dy: float = -7, label_size: int = 11, label_anchor: str = "middle") -> str:
    da = ' stroke-dasharray="6 5"' if dashed else ""
    parts = [f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{sw}"{da} marker-end="url(#{marker})"/>']
    if label:
        parts.append(text((x1 + x2) / 2 + label_dx, (y1 + y2) / 2 + label_dy, label, size=label_size,
                          fill=MUTED, anchor=label_anchor))
    return "".join(parts)


def path_arrow(d: str, color: str = MUTED, marker: str = "arrow-muted", dashed: bool = False, sw: float = 1.6) -> str:
    da = ' stroke-dasharray="6 5"' if dashed else ""
    return f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{da} marker-end="url(#{marker})"/>'


def footer(width: int, height: int, note: str) -> str:
    return (f'<line x1="40" y1="{height - 44}" x2="{width - 40}" y2="{height - 44}" stroke="{BORDER}" stroke-width="1"/>' +
            text(40, height - 20, note, size=10.5, fill=DIM) +
            text(width - 40, height - 20, "Janus CryptoBOM · public architecture diagram", size=10.5, fill=DIM, anchor="end"))


def system_architecture() -> str:
    W, H = 1240, 820
    parts = [title_block("Janus CryptoBOM — System Architecture",
                         "Open-source cryptographic posture management and safe migration control plane", W)]
    parts.append(box(40, 112, 1160, 86, "Operators & automation", [], accent=CYAN, heading_size=15))
    chips = ["React dashboard", "REST + WebSocket", "OpenAPI 3", "SDKs: Go / Python / TS",
             "CLI · Terraform · Ansible", "GitHub Action / CI gate"]
    cx = 58
    for chip in chips:
        width = max(120, len(chip) * 7.0 + 24)
        parts.append(pill(cx, 148, chip, CYAN, width))
        cx += width + 12

    parts.append(box(40, 230, 250, 322, "Edge (optional)", [
        "Arremon reverse proxy",
        "TLS 1.3 / mTLS termination",
        "HSM / PKCS#11 signing",
        "LLM guard + request controls",
        "HA / zero-downtime reloads",
        "Can run without it: direct",
        "TLS with file-backed secrets",
    ], accent=BLUE, heading_size=16))
    parts.append(text(62, 524, "Optional production edge", size=11, fill=DIM, weight="600"))

    sx, sy, sw, sh = 330, 216, 580, 350
    parts.append(rect(sx, sy, sw, sh, fill=PANEL, stroke=EMERALD, rx=18, sw=1.6))
    parts.append(text(sx + 22, sy + 32, "Go control plane (server/)", size=17, weight="700"))
    parts.append(text(sx + 22, sy + 52, "Single deployable · stateless API replicas supported", size=11.5, fill=MUTED))
    cards = [
        ("Identity & tenancy", ["OIDC / SAML / LDAP / SCIM", "JWT, MFA, step-up, RBAC", "Tenant envelope keys"], CYAN),
        ("Policy & readiness", ["NIST PQC, CNSA 2.0, ISO, SOC 2", "Risk scoring, exceptions", "Evidence bundles"], EMERALD),
        ("Inventory & CBOM", ["Assets, components, findings", "CycloneDX 1.6, SBOM import", "Search, views, exports"], EMERALD),
        ("Orchestration", ["m-of-n approvals + windows", "Recipes, sandbox, waves", "Signed commands + rollback"], AMBER),
        ("Crisis & cases", ["Scenarios, exposure, actions", "Traffic blocks, quarantine", "SOC cases, SLAs, tickets"], RED),
        ("Workers & reporting", ["Exports, reports, webhooks", "LLM batches, agentless", "Retention, legal hold, DSAR"], VIOLET),
    ]
    for i, (heading, body, accent) in enumerate(cards):
        col, row = i % 2, i // 2
        cx = sx + 20 + col * 275
        cy = sy + 74 + row * 88
        parts.append(rect(cx, cy, 263, 78, fill=PANEL2, stroke=accent, rx=12, sw=1.1))
        parts.append(text(cx + 14, cy + 22, heading, size=12.8, weight="700", fill=TEXT))
        parts.append(lines(cx + 14, cy + 40, body, size=10.8, fill=MUTED, line_height=14))

    dx, dy, dw = 940, 216, 260
    parts.append(box(dx, dy, dw, 140, "PostgreSQL", [
        "Tenant-scoped data + RLS checks",
        "Versioned transactional migrations",
        "Tamper-evident audit hash chain",
        "Retention · legal hold · DSAR",
    ], accent=EMERALD, heading_size=15, body_size=11.5))
    parts.append(box(dx, dy + 156, dw, 102, "Egress-guarded integrations", [
        "LLM · SIEM · webhooks · SMTP",
        "Vault / KMS / PKI / CMDB / Git",
    ], accent=VIOLET, heading_size=15, body_size=11.8))
    parts.append(box(dx, dy + 274, dw, 76, "Secrets & HSM", [
        "File/env secrets · PKCS#11 · ML-DSA",
    ], accent=AMBER, heading_size=15, body_size=11.5))

    parts.append(box(40, 596, 730, 150, "Managed endpoints, imports & edge data paths", [], accent=EMERALD, heading_size=15))
    bottom_chips = [
        ("Rust agents", "Linux · Windows · macOS"),
        ("Passive by default", "Active mutation gated"),
        ("Offline queue", "Signed apply + rollback"),
        ("Agentless SSH", "Vaulted creds, pinned host key"),
    ]
    bx = 58
    for heading, body in bottom_chips:
        w = 132
        parts.append(rect(bx, 634, w, 46, fill=PANEL2, stroke=BORDER, rx=10, sw=1))
        parts.append(text(bx + 10, 656, heading, size=11.2, weight="700", fill=TEXT))
        parts.append(text(bx + 10, 672, body, size=9.2, fill=MUTED))
        bx += w + 10
    # full-width importers chip on the second row
    parts.append(rect(58, 696, 694, 34, fill=PANEL2, stroke=BORDER, rx=10, sw=1))
    parts.append(text(70, 717, "Importers: CycloneDX · SPDX · Kubernetes · Dockerfile · CloudFormation · Terraform · CI · KMS/HSM · PKI · container images · Git diff", size=10.2, fill=MUTED))

    parts.append(box(800, 596, 400, 150, "Trust contract", [
        "Proto contract: proto/janus.proto",
        "gRPC over TLS 1.3 + host-bound auth",
        "HMAC commands · optional ML-DSA pinning",
        "Least privilege · SSRF-safe egress",
        "No default credentials · fail closed",
    ], accent=CYAN, heading_size=15, body_size=11.8))

    parts.append(arrow(620, 198, 620, 214, color=EMERALD, marker="arrow-emerald"))
    parts.append(arrow(290, 300, 328, 300, color=BLUE, marker="arrow-blue", label="HTTPS", label_dy=-12))
    parts.append(arrow(910, 390, 938, 390, color=EMERALD, marker="arrow-emerald"))
    parts.append(arrow(620, 566, 620, 594, color=EMERALD, marker="arrow-emerald", dashed=True, label="HTTPS · gRPC · WebSocket", label_dy=-8))
    parts.append(footer(W, H, "Simplified overview. See docs/ARCHITECTURE.md for trust boundaries, data model and module layout."))
    return doc(W, H, "Janus CryptoBOM system architecture",
               "Diagram showing operators and automation, optional Arremon edge, Go control plane modules, PostgreSQL, guarded integrations and managed endpoints.", "".join(parts))


def data_flow() -> str:
    W, H = 1240, 800
    parts = [title_block("From cryptographic discovery to verified, auditable change",
                         "Data flow across discovery, normalization, assessment, planning, execution and proof", W)]
    cards = [
        ("1 · Discover", ["Source, binaries, dependencies", "Configs, TLS endpoints, OS stores", "Agentless SSH, plugins, imports"], CYAN),
        ("2 · Normalize & CBOM", ["Assets, components, evidence", "CycloneDX 1.6 CBOM", "Confidence + sensitivity labels"], CYAN),
        ("3 · Assess", ["Policy profiles & framework packs", "Quantum readiness + risk score", "Findings & exceptions"], EMERALD),
        ("4 · Plan & simulate", ["Wave plans + blast-radius preview", "Deterministic recipes + sandbox", "Crisis exposure & action plans"], AMBER),
        ("5 · Approve & execute", ["m-of-n approvals, step-up, windows", "Signed commands to agents", "Backup → patch → validate → probe"], AMBER),
        ("6 · Verify & prove", ["TLS/hybrid verification + rollback", "Evidence, audit chain, reports", "SIEM/webhook + readiness update"], EMERALD),
    ]
    coords = [(40, 124), (450, 124), (860, 124), (860, 388), (450, 388), (40, 388)]
    for (heading, body, accent), (x, y) in zip(cards, coords):
        parts.append(box(x, y, 340, 184, heading, body, accent=accent, heading_size=17, body_size=12.3))
    parts.append(arrow(380, 204, 448, 204, color=CYAN, marker="arrow-cyan", label="telemetry", label_dy=-10))
    parts.append(arrow(790, 204, 858, 204, color=EMERALD, marker="arrow-emerald", label="evidence", label_dy=-10))
    parts.append(path_arrow("M 1030 308 C 1030 344 1030 350 1030 386", color=AMBER, marker="arrow-amber"))
    parts.append(text(1042, 354, "risk + plan", size=10.5, fill=MUTED))
    parts.append(arrow(860, 470, 792, 470, color=AMBER, marker="arrow-amber", label="approved", label_dy=-10))
    parts.append(arrow(450, 470, 382, 470, color=EMERALD, marker="arrow-emerald", label="outcome", label_dy=-10))
    # Continuous loop inside left padding
    parts.append(path_arrow("M 32 470 C 14 470 14 204 38 204", color=EMERALD, marker="arrow-emerald", dashed=True))
    parts.append(text(40, 596, "Continuous posture loop: verified outcomes update inventory, risk and future wave plans.", size=11.5, fill=DIM))
    parts.append(rect(40, 616, 1160, 112, fill=PANEL, stroke=EMERALD, rx=16, sw=1.4))
    parts.append(text(62, 646, "Evidence & audit rail", size=16, weight="700"))
    parts.append(lines(62, 670, [
        "Every tenant-scoped action is attributable (actor, tenant, timestamp, request context). Audit append failures surface as metrics/alerts.",
        "Secrets are redacted or encrypted at rest; LLM evidence passes through deterministic DLP; exports support CycloneDX, CSV, SARIF, SIEM and OCSF.",
        "Passive/read-only discovery is the default. Active probing, memory scraping, mutation and external connectors are explicit, policy-gated opt-ins.",
    ], size=12, fill=MUTED, line_height=19))
    parts.append(footer(W, H, "Human review remains in the loop for remediation; unsupported transformations are never applied blindly."))
    return doc(W, H, "Janus CryptoBOM data flow",
               "Six-stage data flow from discovery and CBOM normalization through assessment, planning, governed execution and verification, with an evidence and audit rail.", "".join(parts))


def trust_boundaries() -> str:
    W, H = 1240, 860
    parts = [title_block("Trust boundaries & defence in depth",
                         "What is exposed, what is enforced, and where secrets and cryptographic keys live", W)]
    # Band 1 external
    parts.append(rect(40, 112, 1160, 92, fill=PANEL, stroke=BORDER, rx=14))
    parts.append(text(62, 140, "External / untrusted", size=15, weight="700", fill=CYAN))
    parts.append(lines(62, 162, ["Approved users & automation · Git/CI providers · LLM/SIEM/PKI/KMS/CMDB APIs · webhook receivers · agent traffic"], size=12, fill=MUTED))
    parts.append(rect(40, 218, 1160, 30, fill="#10261f", stroke=CYAN, rx=10, sw=1, opacity=0.9))
    parts.append(text(620, 238, "Boundary 1 — TLS · OIDC/SAML/LDAP/SCIM · scoped tokens & RBAC · rate limits · SSRF-pinned egress · redirect refusal",
                      size=11.5, fill=TEXT, weight="600", anchor="middle"))
    # Band 2 optional edge
    parts.append(rect(40, 262, 1160, 96, fill=PANEL, stroke=BLUE, rx=14, sw=1.3, opacity=0.92))
    parts.append(text(62, 290, "Optional Arremon edge", size=15, weight="700", fill=BLUE))
    parts.append(lines(62, 312, ["TLS 1.3 / mTLS termination · reverse proxy & WAF-style controls · HSM / PKCS#11 signing · LLM guard sidecar · zero-downtime reloads"], size=12, fill=MUTED))
    parts.append(rect(40, 372, 1160, 30, fill="#10261f", stroke=EMERALD, rx=10, sw=1, opacity=0.9))
    parts.append(text(620, 392, "Boundary 2 — Per-agent identities · mTLS or signed agent requests · least privilege · signed config/commands",
                      size=11.5, fill=TEXT, weight="600", anchor="middle"))
    # Band 3 control plane
    parts.append(rect(40, 416, 1160, 126, fill=PANEL, stroke=EMERALD, rx=14, sw=1.5))
    parts.append(text(62, 446, "Control plane (Go server)", size=16, weight="700", fill=EMERALD))
    ctriples = [
        ("Authentication & tenancy", ["JWT sessions, MFA, step-up, SCIM, OAuth2", "Tenant scoping on reads and writes"]),
        ("Authorization & approval", ["RBAC + scoped tokens, m-of-n gates", "Change windows/tickets, maker-checker"]),
        ("Audit & integrity", ["Append-only hash-chained audit logs", "Tamper verification + audit packs"]),
    ]
    for i, (heading, body) in enumerate(ctriples):
        x = 62 + i * 372
        parts.append(rect(x, 460, 354, 68, fill=PANEL2, stroke=BORDER, rx=10, sw=1))
        parts.append(text(x + 12, 482, heading, size=12.5, weight="700"))
        parts.append(lines(x + 12, 500, body, size=10.8, fill=MUTED, line_height=14))
    # Band 4 data
    parts.append(rect(40, 562, 1160, 108, fill=PANEL, stroke=AMBER, rx=14, sw=1.3, opacity=0.93))
    parts.append(text(62, 590, "Data at rest", size=15, weight="700", fill=AMBER))
    parts.append(lines(62, 612, [
        "PostgreSQL: tenant envelope-encrypted secrets (KEK + per-tenant DEKs), legal hold, retention, DSAR export/purge, backup/restore runbooks.",
        "No secrets in API responses; file/env secret providers supported; redacted diagnostics and DLP-sanitized LLM evidence.",
    ], size=12, fill=MUTED, line_height=20))
    parts.append(text(1140, 650, "KEK / DEK · backup · restore drill", size=10.8, fill=DIM, anchor="end"))
    # Band 5 endpoints
    parts.append(rect(40, 690, 1160, 108, fill=PANEL, stroke=CYAN, rx=14, sw=1.3, opacity=0.93))
    parts.append(text(62, 718, "Managed endpoints", size=15, weight="700", fill=CYAN))
    parts.append(lines(62, 740, [
        "Rust agents verify host-bound commands (HMAC + optional ML-DSA pinned trust), allowlist config paths, back up and atomically apply with rollback.",
        "Quarantine pauses command delivery; OS-level firewall enforcement (nftables / Windows firewall / macOS pf) is reversible and policy-versioned.",
    ], size=12, fill=MUTED, line_height=20))
    parts.append(footer(W, H, "Threat model, cryptographic protocol details and deployment guidance live in SECURITY.md and docs/ARCHITECTURE.md."))
    return doc(W, H, "Janus CryptoBOM trust boundaries",
               "Defence-in-depth diagram showing external actors, optional Arremon edge, control plane, data at rest and managed endpoints with boundary controls.", "".join(parts))


def discovery_coverage() -> str:
    W, H = 1240, 820
    parts = [title_block("Discovery coverage — broad, evidence-grade, passive by default",
                         "Each modality records provenance and confidence; active or invasive modes require explicit opt-in", W)]
    cards = [
        ("Source code", ["Language/detector patterns, comments & strings suppressed", "Inline suppression & .janusignore", "Lexical; AST/dataflow is roadmap"], CYAN, "passive"),
        ("Binaries", ["PE / ELF / Mach-O imports & exports", "Optional x86/x64 .text disassembly evidence", "No execution"], CYAN, "passive"),
        ("Dependencies", ["npm · Go · Python · Rust · Maven manifests", "Deduplicated components", "OSV.dev enrichment where configured"], CYAN, "passive"),
        ("Config & platforms", ["nginx · Apache · OpenSSH · OpenSSL · Java", "Windows SChannel policy/registry", "Directive-aware parsing"], CYAN, "passive"),
        ("Network & TLS", ["TLS versions, cipher suites, ALPN", "X.509 chain, OCSP/CRL checks", "STARTTLS + hybrid/PQC probes"], AMBER, "opt-in active"),
        ("OS crypto surfaces", ["Windows CNG/SChannel + cert stores", "macOS keychain certs + OS version", "Linux crypto-policies via configs"], CYAN, "read-only"),
        ("Runtime & plugins", ["Process/module discovery", "Memory scraping off by default", "Sandboxed external plugins (signed)"], AMBER, "opt-in"),
        ("Agentless SSH", ["Vaulted creds + pinned host key", "Fixed read-only POSIX probe", "Schedule/run-now jobs + limits"], CYAN, "read-only"),
        ("SBOM / CBOM import", ["CycloneDX & SPDX ingestion", "Policy assessment + findings", "Synthetic asset provenance"], CYAN, "API import"),
        ("Cloud & containers", ["Kubernetes · Dockerfile · Compose", "CloudFormation · Terraform · CI workflows", "Container image layers + KMS/HSM keys"], CYAN, "API import"),
        ("PKI & trust inventory", ["PEM/JSON certificate bundles", "Expiry, key-size, chain, PQC checks", "Vault / Venafi / Keyfactor sync"], CYAN, "read-only/import"),
        ("Git / PR review", ["Unified diff added-lines scan", "Weak TLS/cipher/key/private-key checks", "PR comment + commit status helpers"], CYAN, "CI integration"),
    ]
    card_w, card_h, gap = 275, 168, 20
    for i, (heading, body, accent, mode) in enumerate(cards):
        col, row = i % 4, i // 4
        x = 40 + col * (card_w + gap)
        y = 118 + row * (card_h + 16)
        parts.append(rect(x, y, card_w, card_h, fill=PANEL2, stroke=accent, rx=14, sw=1.15, opacity=0.96))
        parts.append(text(x + 14, y + 26, heading, size=14, weight="700"))
        parts.append(lines(x + 14, y + 47, body, size=10.8, fill=MUTED, line_height=14.5))
        # mode badge
        bw = max(68, len(mode) * 6.2 + 22)
        parts.append(f'<rect x="{x + 14}" y="{y + card_h - 28}" width="{bw}" height="20" rx="10" fill="{PANEL}" stroke="{accent}" stroke-opacity="0.7" stroke-width="1"/>')
        parts.append(text(x + 14 + bw / 2, y + card_h - 14, mode, size=9.8, fill=TEXT, weight="600", anchor="middle"))
    parts.append(rect(40, 694, 1160, 62, fill=PANEL, stroke=BORDER, rx=14))
    parts.append(lines(60, 718, [
        "Coverage is intentionally honest: lexical/source and config detectors are strongest today; AST/dataflow, full OS runtime depth and macOS",
        "packaging/signed build validation remain roadmap work. Every finding carries source file/tool, confidence and evidence provenance.",
    ], size=11.8, fill=MUTED, line_height=17))
    parts.append(footer(W, H, "See docs/GUIDE.md for modality details and docs/BENCHMARKS.md for curated accuracy measurements."))
    return doc(W, H, "Janus CryptoBOM discovery coverage",
               "Matrix of discovery modalities including source, binaries, dependencies, config, TLS, OS stores, runtime/plugins, agentless SSH, imports, cloud/containers, PKI and Git/PR review with default modes.", "".join(parts))


def lifeline_diagram(title: str, subtitle: str, actors: list[tuple[str, str]], steps: list[tuple[int, int, str, str, bool]],
                     note: str, height: int = 900, width: int = 1240) -> str:
    """Sequence diagram helper.

    actors: (name, role) — ordered left to right.
    steps: (from_index, to_index, label, color_name, dashed_response) with self-message when from == to.
    """
    parts = [title_block(title, subtitle, width)]
    colors = {"emerald": EMERALD, "cyan": CYAN, "amber": AMBER, "blue": BLUE, "violet": VIOLET, "red": RED, "muted": MUTED}
    markers = {"emerald": "arrow-emerald", "cyan": "arrow-cyan", "amber": "arrow-amber", "blue": "arrow-blue",
               "violet": "arrow-muted", "red": "arrow-red", "muted": "arrow-muted"}
    n = len(actors)
    left, right = 96, width - 96
    xs = [left + (right - left) * (i / max(1, n - 1)) for i in range(n)]
    box_w = min(168, (right - left) / max(1, n) - 10)
    for i, (name, role) in enumerate(actors):
        x = xs[i]
        bx = x - box_w / 2
        parts.append(rect(bx, 108, box_w, 58, fill=PANEL2, stroke=EMERALD if i in (0, n - 1) else CYAN, rx=12, sw=1.2))
        parts.append(text(x, 132, name, size=12.5, weight="700", anchor="middle"))
        parts.append(text(x, 150, role, size=9.5, fill=MUTED, anchor="middle"))
        parts.append(f'<line x1="{x}" y1="166" x2="{x}" y2="{height - 106}" stroke="{BORDER}" stroke-width="1.2" stroke-dasharray="4 6"/>')
    y = 200
    step_gap = min(48, (height - 300) / max(1, len(steps)))
    for idx, (frm, to, label, color_name, dashed) in enumerate(steps):
        color = colors.get(color_name, MUTED)
        marker = markers.get(color_name, "arrow-muted")
        parts.append(f'<circle cx="42" cy="{y - 4}" r="11" fill="{PANEL3}" stroke="{color}" stroke-width="1"/>')
        parts.append(text(42, y, str(idx + 1), size=9.5, fill=TEXT, weight="700", anchor="middle"))
        if frm == to:
            x = xs[frm]
            parts.append(f'<path d="M {x} {y - 8} h 46 v 22 h -42" fill="none" stroke="{color}" stroke-width="1.6" marker-end="url(#{marker})"/>')
            parts.append(text(x + 56, y + 6, label, size=11, fill=TEXT))
        else:
            x1, x2 = xs[frm], xs[to]
            direction = 1 if x2 > x1 else -1
            dash_attr = ' stroke-dasharray="6 5"' if dashed else ""
            parts.append(f'<line x1="{x1}" y1="{y - 4}" x2="{x2 - direction * 4}" y2="{y - 4}" stroke="{color}" stroke-width="1.6"{dash_attr} marker-end="url(#{marker})"/>')
            mid = (x1 + x2) / 2
            anchor = "middle"
            lx = mid
            if abs(x2 - x1) < 190:
                lx = max(x1, x2) + 10
                anchor = "start"
            parts.append(text(lx, y - 13, label, size=10.8, fill=TEXT, anchor=anchor))
        y += step_gap
    note_y = height - 92
    parts.append(rect(40, note_y, width - 80, 48, fill=PANEL, stroke=BORDER, rx=12))
    parts.append(text(58, note_y + 29, note, size=11.2, fill=MUTED))
    parts.append(footer(width, height, "Reference workflow — illustrative usage pattern, not a customer claim or measured outcome."))
    return doc(width, height, title, subtitle, "".join(parts))


def migration_sequence() -> str:
    actors = [
        ("Operator", "reviewer / admin"),
        ("Dashboard / API", "REST + WS"),
        ("Policy & approvals", "gates + m-of-n"),
        ("Orchestrator", "signer + queue"),
        ("Agent", "verify + apply"),
        ("Target service", "config / TLS"),
        ("Audit & evidence", "hash chain"),
    ]
    steps = [
        (0, 1, "Select finding or wave; preview recipe / dry-run", "cyan", False),
        (1, 2, "Evaluate policy, risk and safety gates", "emerald", False),
        (2, 1, "Readiness, impact and blockers", "emerald", True),
        (1, 2, "Request step-up, m-of-n approval, window/ticket check", "amber", False),
        (2, 1, "Approved command request", "amber", True),
        (1, 3, "Enqueue durable command", "amber", False),
        (3, 4, "Signed command: HMAC (+ optional ML-DSA / HSM)", "amber", False),
        (4, 4, "Verify signature, host binding, allowlist, denied-algo guard", "cyan", False),
        (4, 5, "Backup → atomic patch → validate → reload", "cyan", False),
        (5, 4, "Reload result + TLS/hybrid probe evidence", "emerald", True),
        (4, 3, "Outcome + evidence; automatic rollback on failure", "emerald", True),
        (3, 6, "Audit append, readiness update, webhook/notification", "violet", False),
        (3, 1, "Verification result and evidence links", "emerald", True),
        (1, 0, "Human review; close, promote or follow-up rollback", "emerald", True),
    ]
    return lifeline_diagram(
        "Safe migration sequence",
        "Dry-run → approval → signed execution → verification → rollback on failure",
        actors, steps,
        "Active mutation is off by default. Unsupported changes stay human-reviewed; deterministic recipes cover supported config platforms.",
        height=940,
    )


def case_study_fleet() -> str:
    actors = [
        ("Platform engineering", "migration owner"),
        ("Security & GRC", "policy + evidence"),
        ("Janus control plane", "assess + orchestrate"),
        ("Canary ring", "small group"),
        ("Broad fleet", "remaining agents"),
        ("SIEM / audit", "downstream evidence"),
    ]
    steps = [
        (0, 2, "Collect inventory, map services & owners", "cyan", False),
        (2, 1, "Readiness baseline, policy gaps, CBOM evidence", "emerald", False),
        (1, 2, "Approve policy profile, exceptions, m-of-n threshold", "amber", False),
        (0, 2, "Create wave: maintenance window + change ticket", "amber", False),
        (2, 3, "Signed canary commands (e.g. 10% ring)", "amber", False),
        (3, 2, "Post-change TLS/hybrid verification + evidence", "emerald", True),
        (2, 1, "Promotion gate: coverage + command-failure thresholds", "emerald", False),
        (0, 2, "Promote next ring / broad rollout", "amber", False),
        (2, 4, "Signed commands with automatic rollback on failure", "amber", False),
        (4, 2, "Results, evidence and remaining exceptions", "emerald", True),
        (2, 5, "Audit chain, webhook/status write-back, compliance pack", "violet", False),
        (1, 0, "Review evidence, close findings, report readiness", "emerald", True),
    ]
    return lifeline_diagram(
        "Reference scenario — regulated fleet PQC migration",
        "Illustrative enterprise workflow: baseline → canary ring → promotion gates → broad rollout → evidence",
        actors, steps,
        "Combines inventory/CBOM, policy readiness, waves, approval gates, signed agent rollout rings and audit evidence.",
        height=900,
    )


def case_study_crisis() -> str:
    actors = [
        ("Crisis lead", "decision owner"),
        ("SOC analysts", "triage + response"),
        ("Janus crisis planner", "exposure + actions"),
        ("Governance gates", "role/MFA/window"),
        ("Endpoint agents", "firewall + recipes"),
        ("Cases & audit", "case + timeline"),
    ]
    steps = [
        (0, 2, "Select scenario and affected business services", "red", False),
        (2, 1, "Exposure map, blast radius, prioritized plan", "amber", False),
        (1, 2, "Review automatic vs manual actions; choose containment", "amber", False),
        (2, 3, "Check role, MFA step-up, change window, approvals", "amber", False),
        (3, 2, "Authorized action envelope (or explicit block)", "emerald", True),
        (2, 4, "Push traffic-block policy + deterministic recipe commands", "amber", False),
        (4, 4, "Apply nft / Windows firewall / pf; verify and log", "cyan", False),
        (4, 2, "Containment status and evidence attestation", "emerald", True),
        (2, 5, "Materialize SOC case, tasks, SLA and timeline", "violet", False),
        (5, 0, "Track containment, approvals and recovery progress", "emerald", True),
        (0, 2, "Release blocks and rollback when resolved", "emerald", False),
        (2, 5, "Preserve audit trail, decisions and lessons learned", "violet", False),
    ]
    return lifeline_diagram(
        "Reference scenario — cryptographic crisis containment",
        "Illustrative workflow: assess exposure, authorize containment, enforce reversible blocks, open a case, preserve evidence",
        actors, steps,
        "Crisis actions remain gated by role, MFA step-up, approvals/windows; firewall rules are policy-versioned and cleaned up on release.",
        height=900,
    )


def case_study_ci() -> str:
    actors = [
        ("Developer", "opens pull request"),
        ("Git provider / CI", "workflow + checks"),
        ("Janus CI gate", "diff review / gate"),
        ("Policy & API", "assess + readiness"),
        ("Reviewer", "code owner"),
        ("Audit & evidence", "retained decision"),
    ]
    steps = [
        (0, 1, "Open PR with TLS/crypto/key/config changes", "cyan", False),
        (1, 2, "Run Janus CI gate or unified diff review import", "cyan", False),
        (2, 3, "Evaluate added lines and change metadata", "emerald", False),
        (3, 2, "Deterministic findings + readiness threshold result", "emerald", True),
        (2, 1, "SARIF/CBOM artifact + PR comment + commit status", "amber", False),
        (1, 4, "Required check result shown on PR", "amber", False),
        (4, 0, "Request fix or record approved exception/remediation", "amber", False),
        (0, 1, "Push fix; re-run gate", "cyan", False),
        (1, 2, "Re-evaluate changed lines", "cyan", False),
        (2, 1, "Status green when policy threshold met", "emerald", False),
        (1, 4, "Merge allowed by repository policy", "emerald", False),
        (2, 5, "Signed result/evidence retained for audit", "violet", False),
    ]
    return lifeline_diagram(
        "Reference scenario — CI / pull-request crypto guardrails",
        "Illustrative developer workflow: diff review, deterministic findings, PR check and reviewed exceptions",
        actors, steps,
        "The GitHub Action and API gate fail closed on service/input errors; findings are deterministic and never auto-merge code.",
        height=900,
    )


def build() -> None:
    diagrams = {
        "system-architecture.svg": system_architecture(),
        "data-flow.svg": data_flow(),
        "trust-boundaries.svg": trust_boundaries(),
        "discovery-coverage.svg": discovery_coverage(),
        "migration-sequence.svg": migration_sequence(),
        "case-study-fleet-migration.svg": case_study_fleet(),
        "case-study-crisis-response.svg": case_study_crisis(),
        "case-study-ci-gate.svg": case_study_ci(),
    }
    for out in OUT_DIRS:
        out.mkdir(parents=True, exist_ok=True)
        for name, content in diagrams.items():
            (out / name).write_text(content, encoding="utf-8")
    print(f"built {len(diagrams)} diagrams -> {', '.join(str(p.relative_to(ROOT)) for p in OUT_DIRS)}")


if __name__ == "__main__":
    build()
