import os
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from typing import Dict, Any

def generate_pdf_report(incident: Dict[str, Any], investigation: Dict[str, Any]) -> str:
    """
    Generates a professional PDF Incident Report using reportlab.
    Saves the PDF and returns its absolute path.
    """
    # Create reports directory inside backend
    reports_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")
    os.makedirs(reports_dir, exist_ok=True)
    
    filename = f"Incident_Report_{incident.get('id', '0')}_{datetime.utcnow().strftime('%Y%m%d%H%M%S')}.pdf"
    pdf_path = os.path.join(reports_dir, filename)
    
    # Establish document
    doc = SimpleDocTemplate(
        pdf_path,
        pagesize=letter,
        rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40
    )
    
    styles = getSampleStyleSheet()
    
    # Create custom ParagraphStyles
    # Modify existing BodyText and Normal styles or create unique ones
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=24,
        leading=28,
        textColor=colors.HexColor('#0F172A'), # Slate 900
        spaceAfter=15
    )
    
    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=12,
        leading=16,
        textColor=colors.HexColor('#64748B'), # Slate 500
        spaceAfter=25
    )
    
    section_heading = ParagraphStyle(
        'SectionHeading',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=14,
        leading=18,
        textColor=colors.HexColor('#1E293B'), # Slate 800
        spaceBefore=15,
        spaceAfter=10,
        keepWithNext=True
    )
    
    body_style = ParagraphStyle(
        'ReportBody',
        parent=styles['BodyText'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor('#334155'), # Slate 700
        spaceAfter=8
    )
    
    code_style = ParagraphStyle(
        'ReportCode',
        parent=styles['Code'],
        fontName='Courier',
        fontSize=8,
        leading=10,
        textColor=colors.HexColor('#0F172A'),
        backColor=colors.HexColor('#F8FAFC'),
        borderColor=colors.HexColor('#E2E8F0'),
        borderWidth=0.5,
        borderPadding=5,
        spaceAfter=10
    )
    
    story = []
    
    # Header block / Logo
    story.append(Paragraph("AI SECURITY REASONING ENGINE", subtitle_style))
    story.append(Paragraph(f"Incident Report: {incident.get('attack_type', 'Security Threat')}", title_style))
    story.append(Paragraph(f"Generated on {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", subtitle_style))
    
    # Metadata Table
    severity_color = '#EF4444' # Red
    if incident.get('severity') == 'Low':
        severity_color = '#10B981' # Green
    elif incident.get('severity') == 'Medium':
        severity_color = '#F59E0B' # Amber
    elif incident.get('severity') == 'Critical':
        severity_color = '#7F1D1D' # Deep Red
        
    metadata_data = [
        [
            Paragraph("<b>Incident ID:</b>", body_style), Paragraph(str(incident.get('id', 'N/A')), body_style),
            Paragraph("<b>Threat Score:</b>", body_style), Paragraph(f"{incident.get('threat_score', 0)}/100", body_style)
        ],
        [
            Paragraph("<b>Attack Category:</b>", body_style), Paragraph(incident.get('attack_type', 'N/A'), body_style),
            Paragraph("<b>Severity:</b>", body_style), Paragraph(f"<font color='{severity_color}'><b>{incident.get('severity', 'N/A')}</b></font>", body_style)
        ],
        [
            Paragraph("<b>ML Confidence:</b>", body_style), Paragraph(f"{incident.get('confidence', 'N/A')} ({incident.get('predicted_probability', 0.0)*100:.1f}%)", body_style),
            Paragraph("<b>Detection Time:</b>", body_style), Paragraph(str(incident.get('created_at', 'N/A'))[:19], body_style)
        ]
    ]
    
    t_meta = Table(metadata_data, colWidths=[120, 150, 100, 150])
    t_meta.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#F8FAFC')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#E2E8F0')),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#F1F5F9')),
        ('PADDING', (0,0), (-1,-1), 8),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    
    story.append(t_meta)
    story.append(Spacer(1, 15))
    
    # Executive Summary
    story.append(Paragraph("Executive Summary", section_heading))
    story.append(Paragraph(investigation.get("summary", "No summary available."), body_style))
    story.append(Spacer(1, 10))
    
    # Root Cause Analysis
    story.append(Paragraph("Root Cause Analysis", section_heading))
    story.append(Paragraph(investigation.get("root_cause", "No root cause analysis available."), body_style))
    story.append(Spacer(1, 10))
    
    # Risk Explanation
    story.append(Paragraph("Potential Risk & Impact", section_heading))
    story.append(Paragraph(investigation.get("risk_explanation", "No risk explanation available."), body_style))
    story.append(Spacer(1, 10))

    # Affected Assets
    story.append(Paragraph("Affected Assets", section_heading))
    assets = investigation.get("affected_assets", [])
    if assets:
        assets_data = [["Asset Type", "Identifier", "Role"]]
        for a in assets:
            assets_data.append([a.get("type", "N/A"), a.get("name", "N/A"), a.get("role", "N/A")])
            
        t_assets = Table(assets_data, colWidths=[150, 200, 170])
        t_assets.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0F172A')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('BOTTOMPADDING', (0,0), (-1,0), 6),
            ('TOPPADDING', (0,0), (-1,0), 6),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CBD5E1')),
            ('PADDING', (0,0), (-1,-1), 6),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,0), 9),
        ]))
        story.append(t_assets)
    else:
        story.append(Paragraph("No specific assets identified.", body_style))
    story.append(Spacer(1, 15))
    
    # Page Break for Timeline and Commands
    story.append(PageBreak())
    
    # Timeline
    story.append(Paragraph("Incident Timeline", section_heading))
    timeline_events = investigation.get("timeline", [])
    if timeline_events:
        timeline_data = [["Timestamp", "Event Description", "Severity"]]
        for t_ev in timeline_events:
            # Shorten timestamp if it's long ISO
            ts = str(t_ev.get("timestamp", ""))[:19]
            timeline_data.append([ts, t_ev.get("event", ""), t_ev.get("severity", "Medium")])
            
        t_time = Table(timeline_data, colWidths=[130, 310, 80])
        t_time.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1E293B')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E2E8F0')),
            ('PADDING', (0,0), (-1,-1), 6),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,0), 9),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ]))
        story.append(t_time)
    else:
        story.append(Paragraph("Timeline unavailable.", body_style))
    story.append(Spacer(1, 15))
    
    # Recommendations
    story.append(Paragraph("Defense Recommendations", section_heading))
    recs = investigation.get("recommendations", [])
    for idx, r in enumerate(recs):
        story.append(Paragraph(f"<b>{idx+1}.</b> {r}", body_style))
    story.append(Spacer(1, 10))
    
    # Mitigations Scripting
    story.append(Paragraph("Containment & Mitigation Commands (Suggestions Only)", section_heading))
    cmds = investigation.get("commands", {})
    
    if cmds.get("firewall"):
        story.append(Paragraph("<b>Firewall Configuration Block Rule:</b>", body_style))
        story.append(Paragraph(cmds.get("firewall").replace("\n", "<br/>"), code_style))
        
    if cmds.get("bash"):
        story.append(Paragraph("<b>Linux Containment Command:</b>", body_style))
        story.append(Paragraph(cmds.get("bash").replace("\n", "<br/>"), code_style))
        
    if cmds.get("powershell"):
        story.append(Paragraph("<b>Windows PowerShell Command:</b>", body_style))
        story.append(Paragraph(cmds.get("powershell").replace("\n", "<br/>"), code_style))
        
    # Build doc
    doc.build(story)
    
    return pdf_path
