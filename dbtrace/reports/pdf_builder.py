"""Enterprise PDF Security Audit Report Builder using ReportLab."""

from __future__ import annotations

import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from dbtrace.reports.generator import ExecutiveAssessmentReport


class _NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_footer(total_pages)
            super().showPage()
        super().save()

    def _draw_footer(self, page_count: int):
        self.saveState()
        self.setStrokeColor(colors.HexColor("#E2E8F0"))
        self.setLineWidth(0.75)
        self.line(0.65 * inch, 0.55 * inch, LETTER[0] - 0.65 * inch, 0.55 * inch)
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748B"))
        self.drawString(0.65 * inch, 0.38 * inch, "CONFIDENTIAL — DB-TRACE AI Cloud Database Security Audit")
        self.drawRightString(LETTER[0] - 0.65 * inch, 0.38 * inch, f"Page {self._pageNumber} of {page_count}")
        self.restoreState()


def build_audit_pdf_bytes(report: ExecutiveAssessmentReport) -> bytes:
    """Render an ExecutiveAssessmentReport into a formatted, multi-page binary PDF."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=LETTER,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.75 * inch,
        title=f"DB-TRACE Security Audit - {report.environment_id}",
        author="DB-TRACE AI Security Operations Platform",
    )

    styles = getSampleStyleSheet()
    banner_title = ParagraphStyle(
        "BannerTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=colors.white
    )
    banner_sub = ParagraphStyle(
        "BannerSub", parent=styles["Normal"], fontName="Helvetica", fontSize=9.5, leading=13, textColor=colors.HexColor("#CBD5E1")
    )
    h2_style = ParagraphStyle(
        "SectionH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "Body", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=13, textColor=colors.HexColor("#334155")
    )
    small_bold = ParagraphStyle(
        "SmallBold", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.5, leading=12, textColor=colors.HexColor("#0F172A")
    )
    code_style = ParagraphStyle(
        "CodeBlock",
        parent=styles["Code"],
        fontName="Courier",
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#0F172A"),
        backColor=colors.HexColor("#F1F5F9"),
        borderPadding=6,
    )

    risk_hex = {
        "CRITICAL": "#DC2626",
        "HIGH": "#EA580C",
        "MEDIUM": "#D97706",
        "LOW": "#059669",
    }.get(report.risk_level, "#334155")

    story = []

    # 1. Executive Header Banner
    banner = Table(
        [
            [
                Paragraph("DB-TRACE CLOUD SECURITY AUDIT REPORT", banner_title),
                Paragraph(
                    f"<b>RISK LEVEL</b><br/><font size='13' color='{risk_hex}'><b>{escape(report.risk_level)}</b></font>",
                    ParagraphStyle("Badge", parent=styles["Normal"], alignment=2, textColor=colors.white, fontSize=8, leading=14),
                ),
            ],
            [
                Paragraph(
                    f"Environment: <b>{escape(report.environment_id)}</b> &nbsp;|&nbsp; Provider: <b>{escape(report.provider)}</b> &nbsp;|&nbsp; Scenario: {escape(report.scenario_type)}",
                    banner_sub,
                ),
                Paragraph(f"Generated: {escape(report.generated_at)}", ParagraphStyle("Gen", parent=banner_sub, alignment=2)),
            ],
        ],
        colWidths=[5.1 * inch, 2.1 * inch],
    )
    banner.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 14),
            ("RIGHTPADDING", (0, 0), (-1, -1), 14),
            ("TOPPADDING", (0, 0), (-1, 0), 14),
            ("BOTTOMPADDING", (0, -1), (-1, -1), 12),
        ])
    )
    story.append(banner)
    story.append(Spacer(1, 12))

    # 2. Posture KPI Strip
    n_exp = sum(1 for p in report.top_attack_paths if p.get("label_exploitable") == 1)
    n_fail = sum(1 for c in report.compliance_findings if c.status == "FAIL")
    kpi_tbl = Table(
        [
            [
                Paragraph("<b>Security Posture</b>", small_bold),
                Paragraph("<b>Exploitable Paths</b>", small_bold),
                Paragraph("<b>IAM Principals</b>", small_bold),
                Paragraph("<b>DB Instances</b>", small_bold),
                Paragraph("<b>Compliance Gaps</b>", small_bold),
            ],
            [
                Paragraph(f"<font size='13' color='{risk_hex}'><b>{int(report.overall_posture_score)} / 100</b></font>", body_style),
                Paragraph(f"<font size='13'><b>{n_exp}</b></font>", body_style),
                Paragraph(f"<font size='13'><b>{report.inventory_summary.get('principals', 0)}</b></font>", body_style),
                Paragraph(f"<font size='13'><b>{report.inventory_summary.get('rds_instances', 0)}</b></font>", body_style),
                Paragraph(f"<font size='13'><b>{n_fail} FAIL</b></font>", body_style),
            ],
        ],
        colWidths=[1.44 * inch] * 5,
    )
    kpi_tbl.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F8FAFC")),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ])
    )
    story.append(kpi_tbl)
    story.append(Spacer(1, 10))

    # 3. Section 1: Executive Summary & Attacker Conclusion
    story.append(Paragraph("1. Executive Summary &amp; Attacker Narrative", h2_style))
    story.append(Paragraph(escape(report.executive_summary), body_style))
    story.append(Spacer(1, 6))
    concl_box = Table(
        [[Paragraph(f"<b>Plain-English Attacker Conclusion:</b> {escape(report.attacker_conclusion)}", body_style)]],
        colWidths=[7.2 * inch],
    )
    concl_box.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FEF2F2") if n_exp > 0 else colors.HexColor("#ECFDF5")),
            ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#FECACA") if n_exp > 0 else colors.HexColor("#A7F3D0")),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ])
    )
    story.append(concl_box)

    # 4. Section 2: Discovered Asset Inventory
    story.append(Paragraph("2. Discovered Cloud &amp; Database Asset Inventory", h2_style))
    inv_rows = [[Paragraph("<b>Domain</b>", small_bold), Paragraph("<b>Count</b>", small_bold), Paragraph("<b>Discovered Assets</b>", small_bold)]]
    for label, key in [
        ("IAM Principals / Identities", "principals"),
        ("Compute Workloads", "computes"),
        ("Security Groups / Firewalls", "security_groups"),
        ("Database Instances", "databases"),
        ("PostgreSQL Roles", "db_roles"),
        ("Sensitive / PII Tables", "sensitive_tables"),
    ]:
        items = report.resource_inventory.get(key, [])
        preview = ", ".join(items[:6]) + (f" (+{len(items) - 6} more)" if len(items) > 6 else "")
        inv_rows.append([
            Paragraph(escape(label), body_style),
            Paragraph(str(len(items)), body_style),
            Paragraph(escape(preview or "None discovered / restricted"), body_style),
        ])
    inv_tbl = Table(inv_rows, colWidths=[1.85 * inch, 0.65 * inch, 4.7 * inch])
    inv_tbl.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
            ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E2E8F0")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ])
    )
    story.append(inv_tbl)

    # 5. Section 3: Top Attack Paths & Step-by-Step Kill Chain
    story.append(Paragraph("3. Attack Path &amp; Threat Chain Analysis", h2_style))
    if report.top_attack_paths:
        path_rows = [[
            Paragraph("<b>Path ID</b>", small_bold),
            Paragraph("<b>Entry &rarr; Target</b>", small_bold),
            Paragraph("<b>Risk</b>", small_bold),
            Paragraph("<b>Status &amp; Reason</b>", small_bold),
        ]]
        for p in report.top_attack_paths[:5]:
            verdict = "EXPLOITABLE" if p.get("label_exploitable") == 1 else f"Blocked ({p.get('failure_reason', 'guarded')})"
            v_col = "#DC2626" if p.get("label_exploitable") == 1 else "#059669"
            path_rows.append([
                Paragraph(escape(str(p.get("path_id", ""))), body_style),
                Paragraph(
                    escape(f"{p.get('entry_name', p.get('entry_principal_id', ''))} -> {p.get('db_role_name', '')} -> {p.get('db_table_name', '')}"),
                    body_style,
                ),
                Paragraph(f"<b>{round(float(p.get('risk_score', 0.0)) * 100)}%</b>", body_style),
                Paragraph(f"<font color='{v_col}'><b>{escape(verdict)}</b></font>", body_style),
            ])
        ptbl = Table(path_rows, colWidths=[1.35 * inch, 3.05 * inch, 0.7 * inch, 2.1 * inch])
        ptbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
                ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E2E8F0")),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ])
        )
        story.append(ptbl)
    else:
        story.append(Paragraph("No candidate attack paths enumerated for this environment.", body_style))

    # 6. Section 4: TreeSHAP Explainability Evidence
    if report.shap_evidence:
        story.append(Paragraph("4. Explainable AI (TreeSHAP) Risk Drivers", h2_style))
        shap_rows = [[Paragraph("<b>Security Feature</b>", small_bold), Paragraph("<b>Observed Value</b>", small_bold), Paragraph("<b>SHAP Log-Odds Impact</b>", small_bold)]]
        for item in report.shap_evidence[:6]:
            sv = float(item.get("shap_value", 0.0))
            col = "#DC2626" if sv > 0 else "#059669"
            shap_rows.append([
                Paragraph(escape(str(item.get("label", item.get("feature", "")))), body_style),
                Paragraph(escape(str(item.get("value", ""))), body_style),
                Paragraph(f"<font color='{col}'><b>{sv:+.4f}</b></font>", body_style),
            ])
        stbl = Table(shap_rows, colWidths=[4.5 * inch, 1.1 * inch, 1.6 * inch])
        stbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
                ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E2E8F0")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ])
        )
        story.append(KeepTogether([stbl]))

    # 7. Section 5: Compliance Matrix
    story.append(Paragraph("5. Regulatory &amp; Framework Compliance Mapping", h2_style))
    comp_rows = [[
        Paragraph("<b>Framework</b>", small_bold),
        Paragraph("<b>ID</b>", small_bold),
        Paragraph("<b>Control Requirement</b>", small_bold),
        Paragraph("<b>Status</b>", small_bold),
        Paragraph("<b>Assessed Resource(s)</b>", small_bold),
    ]]
    comp_styles = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E2E8F0")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for r_idx, c in enumerate(report.compliance_findings, start=1):
        is_fail = c.status == "FAIL"
        scol = "#DC2626" if is_fail else "#059669"
        bg = colors.HexColor("#FEF2F2") if is_fail else colors.HexColor("#ECFDF5")
        comp_styles.append(("BACKGROUND", (3, r_idx), (3, r_idx), bg))
        comp_rows.append([
            Paragraph(escape(c.framework), body_style),
            Paragraph(escape(c.control_id), body_style),
            Paragraph(escape(c.control_name), body_style),
            Paragraph(f"<font color='{scol}'><b>{escape(c.status)}</b></font>", body_style),
            Paragraph(escape(c.resource), body_style),
        ])
    ctbl = Table(comp_rows, colWidths=[1.35 * inch, 0.55 * inch, 2.35 * inch, 0.65 * inch, 2.3 * inch])
    ctbl.setStyle(TableStyle(comp_styles))
    story.append(ctbl)

    # 8. Section 6: Verified Remediations
    story.append(Paragraph("6. Prioritized Remediation Playbook &amp; Log-Replay Verification", h2_style))
    for rem in report.verified_remediations[:4]:
        block = [
            Paragraph(
                f"<b>{escape(str(rem.get('title', '')))}</b> — <i>{escape(str(rem.get('status', '')))}</i> "
                f"(Eliminates {rem.get('paths_eliminated', 0)} path(s) | "
                f"30-day replay: {rem.get('legit_broken', 0)}/{rem.get('legit_total', 0)} broken queries)",
                small_bold,
            ),
            Spacer(1, 3),
            Paragraph(escape(str(rem.get("patch_snippet", ""))).replace("\n", "<br/>"), code_style),
            Spacer(1, 8),
        ]
        story.append(KeepTogether(block))

    # 9. Academic Model Verification Footer Note
    story.append(HRFlowable(width="100%", thickness=0.75, color=colors.HexColor("#CBD5E1"), spaceBefore=6, spaceAfter=6))
    story.append(
        Paragraph(
            f"<b>AI Engine Verification:</b> {escape(str(report.academic_metrics.get('gnn_architecture', '')))} + "
            f"{escape(str(report.academic_metrics.get('classifier', '')))} | "
            f"5-Fold CV Mean F1: <b>{escape(str(report.academic_metrics.get('mean_f1_score', '')))}</b> | "
            f"Dataset: {escape(str(report.academic_metrics.get('dataset_grounding', '')))}",
            ParagraphStyle("MetaFoot", parent=body_style, fontSize=8, textColor=colors.HexColor("#475569")),
        )
    )

    doc.build(story, canvasmaker=_NumberedCanvas)
    return buf.getvalue()
